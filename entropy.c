/*
 * Password Toolkit
 * ----------------
 * Interactive menu:
 *   1. Verify entropy   - naive vs. estimated "real" entropy
 *   2. Generate password - choose length and character classes
 *   3. Quit
 *
 * Entropy notes:
 *   NAIVE (theoretical) = length * log2(charset_size)
 *   REAL  (estimated)   = naive minus penalties for repeats,
 *                         sequences, dictionary words, leet-speak,
 *                         and low character variety.
 *   Spaces count as valid characters.
 *
 * Password generation uses getrandom() (a CSPRNG) with unbiased
 * rejection sampling, so generated passwords are safe for real use.
 *
 * Compile:  make         (or: gcc -O2 -o entropy entropy.c -lm)
 * Run:      ./entropy
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <math.h>
#include <stdlib.h>
#include <sys/random.h>   /* getrandom() */
#include <errno.h>
#include <limits.h>

#define MAX_PW 256

/* ----- built-in dictionary of common words / passwords ----- */
static const char *DICT[] = {
    "password", "passwd", "admin", "letmein", "welcome", "qwerty",
    "monkey", "dragon", "master", "login", "abc", "iloveyou",
    "sunshine", "princess", "football", "baseball", "shadow",
    "superman", "batman", "trustno", "hello", "world", "secret",
    "summer", "winter", "spring", "autumn", "love", "money",
    "computer", "internet", "google", "michael", "jordan",
    "the", "and", "you", "for", "are", "with", "this", "that",
    "have", "from", "they", "what", "house", "horse", "table",
    "apple", "orange", "banana", "purple", "yellow", "green",
    "happy", "ninja", "rocket", "tiger", "eagle", "ocean",
    NULL
};

/* ===================== ENTROPY HELPERS ===================== */

static char deleet(char c) {
    switch (tolower((unsigned char)c)) {
        case '0': return 'o';
        case '1': return 'i';
        case '3': return 'e';
        case '4': return 'a';
        case '5': return 's';
        case '7': return 't';
        case '8': return 'b';
        case '@': return 'a';
        case '$': return 's';
        case '!': return 'i';
        default:  return (char)tolower((unsigned char)c);
    }
}

static void normalize(const char *in, char *out, size_t n) {
    size_t i = 0;
    for (; in[i] && i < n - 1; i++)
        out[i] = deleet(in[i]);
    out[i] = '\0';
}

static int charset_size(const char *pw, int *out_classes) {
    int lower = 0, upper = 0, digit = 0, space = 0, symbol = 0;
    for (const char *p = pw; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (islower(c))      lower = 1;
        else if (isupper(c)) upper = 1;
        else if (isdigit(c)) digit = 1;
        else if (c == ' ')   space = 1;
        else if (isgraph(c)) symbol = 1;   /* printable punctuation only */
        /* non-printable bytes contribute no class */
    }
    int size = 0;
    if (lower)  size += 26;
    if (upper)  size += 26;
    if (digit)  size += 10;
    if (space)  size += 1;
    if (symbol) size += 32;

    *out_classes = lower + upper + digit + space + symbol;
    return size ? size : 1;
}

static int repeated_chars(const char *pw) {
    int seen[256] = {0};
    int repeats = 0;
    for (const char *p = pw; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (seen[c]) repeats++;
        seen[c] = 1;
    }
    return repeats;
}

/* A run is "sequential" only when all three characters belong to the same
 * class (all letters or all digits), so cross-class runs like "9:;" or "/0"
 * are not mistaken for sequences. */
static int same_seq_class(unsigned char a, unsigned char b, unsigned char c) {
    if (isalpha(a) && isalpha(b) && isalpha(c)) return 1;
    if (isdigit(a) && isdigit(b) && isdigit(c)) return 1;
    return 0;
}

static int sequential_chars(const char *pw) {
    int seq = 0;
    size_t len = strlen(pw);
    for (size_t i = 2; i < len; i++) {
        unsigned char ra = (unsigned char)pw[i - 2];
        unsigned char rb = (unsigned char)pw[i - 1];
        unsigned char rc = (unsigned char)pw[i];
        if (!same_seq_class(ra, rb, rc)) continue;
        char a = (char)tolower(ra);
        char b = (char)tolower(rb);
        char c = (char)tolower(rc);
        if ((b == a + 1 && c == b + 1) ||
            (b == a - 1 && c == b - 1))
            seq++;
    }
    return seq;
}

static int dictionary_coverage(const char *norm) {
    size_t len = strlen(norm);
    int *covered = calloc(len + 1, sizeof(int));
    if (!covered) return 0;

    for (int d = 0; DICT[d]; d++) {
        const char *w = DICT[d];
        size_t wl = strlen(w);
        if (wl < 3 || wl > len) continue;
        for (size_t i = 0; i + wl <= len; i++) {
            if (strncmp(norm + i, w, wl) == 0) {
                for (size_t k = i; k < i + wl; k++) covered[k] = 1;
            }
        }
    }
    int count = 0;
    for (size_t i = 0; i < len; i++) count += covered[i];
    free(covered);
    return count;
}

static const char *verdict_for(double r) {
    if      (r < 28)  return "Very weak";
    else if (r < 36)  return "Weak";
    else if (r < 60)  return "Reasonable";
    else if (r < 128) return "Strong";
    else              return "Very strong";
}

/* Analyze a password and print the full report. */
static void analyze(const char *pw) {
    char norm[MAX_PW];
    size_t len = strlen(pw);
    if (len == 0) {
        printf("Empty password. Entropy = 0 bits.\n");
        return;
    }

    int classes;
    int pool = charset_size(pw, &classes);
    double bits_per_char = log2((double)pool);
    double naive = len * bits_per_char;

    int repeats = repeated_chars(pw);
    int seq     = sequential_chars(pw);
    normalize(pw, norm, sizeof(norm));
    int dict    = dictionary_coverage(norm);

    double penalty = 0.0;
    /* Repeats are penalized, but capped so that a long password drawn from a
     * small pool (which naturally repeats characters) is not driven to zero. */
    double repeat_penalty = repeats * bits_per_char;
    double repeat_cap = naive * 0.5;
    if (repeat_penalty > repeat_cap) repeat_penalty = repeat_cap;
    penalty += repeat_penalty;
    penalty += seq     * bits_per_char * 0.5;
    penalty += dict    * bits_per_char * 0.75;
    if (classes <= 1) penalty += naive * 0.10;

    double real = naive - penalty;
    if (real < 0) real = 0;

    printf("\n--- Results ---\n");
    printf("Length              : %zu characters\n", len);
    printf("Character pool size : %d\n", pool);
    printf("Bits per character  : %.2f\n", bits_per_char);
    printf("Repeated chars      : %d\n", repeats);
    printf("Sequential chars    : %d\n", seq);
    printf("Dictionary chars    : %d\n", dict);
    printf("\n");
    printf("NAIVE entropy : %.2f bits\n", naive);
    printf("REAL  entropy : %.2f bits  (estimate)\n", real);
    printf("\n");
    printf("Strength assessment : %s\n", verdict_for(real));
}

/* ===================== INPUT HELPERS ===================== */

/* Read a whole line (keeps spaces), strips trailing newline.
 * If the line is longer than the buffer, the overflow is drained from
 * stdin so it cannot leak into the next prompt. */
static int read_line(char *buf, size_t n) {
    if (!fgets(buf, (int)n, stdin)) return 0;
    size_t len = strlen(buf);
    if (len && buf[len - 1] == '\n') {
        buf[len - 1] = '\0';
    } else {
        /* No newline read: either the line was truncated or EOF without
         * newline. Drain the rest of the line if more is pending. */
        int c;
        while ((c = getchar()) != '\n' && c != EOF)
            ;
    }
    return 1;
}

/* Ask a yes/no question (default No on empty/invalid). */
static int ask_yes_no(const char *prompt) {
    char buf[32];
    printf("%s [y/N]: ", prompt);
    if (!read_line(buf, sizeof(buf))) return 0;
    return (buf[0] == 'y' || buf[0] == 'Y');
}

/* Ask for a positive integer. Returns -1 on bad input. */
static int ask_int(const char *prompt) {
    char buf[32];
    printf("%s", prompt);
    if (!read_line(buf, sizeof(buf))) return -1;
    char *end;
    errno = 0;
    long v = strtol(buf, &end, 10);
    if (end == buf || *end != '\0' || v <= 0) return -1;
    if (errno == ERANGE || v > INT_MAX) return -1;   /* avoid overflow on cast */
    return (int)v;
}

/* ===================== GENERATOR ===================== */

static const char *SET_LOWER  = "abcdefghijklmnopqrstuvwxyz";
static const char *SET_UPPER  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
static const char *SET_DIGIT  = "0123456789";
static const char *SET_SYMBOL = "!@#$%^&*()-_=+[]{};:,.<>?/";

/* Fill buf with len cryptographically secure random bytes.
 * Returns 0 on success, -1 on failure. Handles short reads and EINTR. */
static int secure_bytes(unsigned char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = getrandom(buf + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;   /* interrupted, retry */
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

/* Return a uniform random value in [0, n) with no modulo bias,
 * using rejection sampling over secure bytes. n must be 1..256. */
static int secure_index(size_t n) {
    if (n <= 1) return 0;
    /* Largest multiple of n that fits in a byte; reject anything above it. */
    unsigned int limit = 256u - (256u % (unsigned int)n);
    unsigned char b;
    for (;;) {
        if (secure_bytes(&b, 1) != 0) {
            fprintf(stderr, "getrandom() failed; cannot generate securely.\n");
            exit(1);
        }
        if (b < limit) return (int)(b % n);
    }
}

static void generate_interactive(void) {
    int length = ask_int("Password length: ");
    if (length <= 0) { printf("Invalid length.\n"); return; }
    if (length > MAX_PW - 1) length = MAX_PW - 1;

    int use_lower  = ask_yes_no("Include lowercase letters?");
    int use_upper  = ask_yes_no("Include uppercase letters?");
    int use_digit  = ask_yes_no("Include numbers?");
    int use_symbol = ask_yes_no("Include special characters?");

    /* Build the pool from chosen classes */
    char pool[256];
    pool[0] = '\0';
    if (use_lower)  strcat(pool, SET_LOWER);
    if (use_upper)  strcat(pool, SET_UPPER);
    if (use_digit)  strcat(pool, SET_DIGIT);
    if (use_symbol) strcat(pool, SET_SYMBOL);

    size_t pool_len = strlen(pool);
    if (pool_len == 0) {
        printf("No character classes selected. Aborting.\n");
        return;
    }

    /* How many classes the user asked for; a password can only contain all
     * of them if it is at least this long. */
    int classes_selected = use_lower + use_upper + use_digit + use_symbol;

    char out[MAX_PW];

    /* Generate, retrying until every selected class appears at least once. */
    int attempts = 0;
    do {
        for (int i = 0; i < length; i++)
            out[i] = pool[secure_index(pool_len)];
        out[length] = '\0';

        int ok = 1;
        if (use_lower  && !strpbrk(out, SET_LOWER))  ok = 0;
        if (use_upper  && !strpbrk(out, SET_UPPER))  ok = 0;
        if (use_digit  && !strpbrk(out, SET_DIGIT))  ok = 0;
        if (use_symbol && !strpbrk(out, SET_SYMBOL)) ok = 0;
        /* Stop if satisfied, or if the password is too short to ever hold
         * every selected class. */
        if (ok || length < classes_selected) break;
    } while (++attempts < 1000);

    printf("\nGenerated password: %s\n", out);
    analyze(out);   /* show its entropy right away */
}

/* ===================== MENU ===================== */

static void print_menu(void) {
    printf("\n========= Password Toolkit =========\n");
    printf("  1. Verify entropy of a password\n");
    printf("  2. Generate a password\n");
    printf("  3. Quit\n");
    printf("====================================\n");
    printf("Choice: ");
}

int main(void) {
    char buf[MAX_PW];
    for (;;) {
        print_menu();
        if (!read_line(buf, sizeof(buf))) break;

        if (strcmp(buf, "1") == 0) {
            char pw[MAX_PW];
            printf("Enter password (spaces allowed): ");
            if (read_line(pw, sizeof(pw)))
                analyze(pw);
        } else if (strcmp(buf, "2") == 0) {
            generate_interactive();
        } else if (strcmp(buf, "3") == 0 ||
                   strcmp(buf, "q") == 0 || strcmp(buf, "Q") == 0) {
            printf("Goodbye.\n");
            break;
        } else {
            printf("Unknown choice: '%s'\n", buf);
        }
    }
    return 0;
}
