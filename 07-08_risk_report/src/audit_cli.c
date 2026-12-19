#define _XOPEN_SOURCE 700
#include <ctype.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "audit.h"
#include "report.h"
#define COLOR_RESET "\033[0m"

/* ---- Command-line options and parsing ---- */
/* Parsed command-line options. */
typedef struct {
    const char *target; RiskLevel min_level; long top;
    int explain, color, verbose, include_pseudo;
    const char *csv_path, *report_path;
} CliOptions;
/* Print command-line help. */
static void usage(FILE *out)
{
    /* fprintf: formatted output to a stream such as stdout or stderr. */
    fprintf(out,
        "File Permission Auditor - scan a folder and rate every file's risk\n\nUsage: audit.exe [options] <directory>\n\n  --min LEVEL   list only entries at or above LEVEL: none, low, medium, high\n                (default: low)\n  --all         same as --min none (also lists clean files)\n  --top N       list only the N riskiest entries\n  --explain     show how each score was calculated\n  --csv FILE    write all stored entries to a CSV file (Person 8)\n"
        "  --report FILE write a text report: Scan Summary + per-file details (Person 8)\n                Both files contain every stored entry, whatever --min/--top\n                shows on screen; use --all to include clean files too.\n  --include-pseudo  also scan /proc and /sys (skipped by default: the kernel\n                makes many of their files world-writable on purpose)\n"
        "  --no-color    plain output (colors are only used on a terminal)\n  -v            print every unreadable path to stderr\n  -h, --help    this help\n");
}
/* Compare two strings ignoring case. */
static int same_text(const char *a, const char *b)
{
    /* tolower: compare letters without caring about upper or lower case. */
    for (; *a && *b; a++, b++) if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
    return *a == '\0' && *b == '\0';
}
/* Parse a risk level name from text. */
static int parse_level(const char *text, RiskLevel *level)
{
    for (int i = 0; i < RISK_LEVEL_COUNT; i++) if (same_text(text, risk_level_name((RiskLevel)i))) { *level = (RiskLevel)i; return 0; }
    return -1;
}
/* Parse command-line options and the target directory. */
static int parse_args(int argc, char **argv, CliOptions *cli)
{
    /* getenv: read an environment variable such as TERM or NO_COLOR. */
    const char *term = getenv("TERM");
    /* memset: clear the options struct to zero. */
    memset(cli, 0, sizeof *cli);
    /* isatty: true when stdout is a terminal, so colors are safe. */
    cli->min_level = RISK_LOW; cli->color = isatty(STDOUT_FILENO) && getenv("NO_COLOR") == NULL;
    if (term != NULL && strcmp(term, "dumb") == 0) cli->color = 0;
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i], *value; char *end = NULL; long n;
        if (!strcmp(arg, "-h") || !strcmp(arg, "--help")) { usage(stdout); return 0; }
        if (!strcmp(arg, "--all")) { cli->min_level = RISK_NONE; continue; } if (!strcmp(arg, "--explain")) { cli->explain = 1; continue; }
        if (!strcmp(arg, "--include-pseudo")) { cli->include_pseudo = 1; continue; } if (!strcmp(arg, "--no-color")) { cli->color = 0; continue; }
        if (!strcmp(arg, "-v")) { cli->verbose = 1; continue; }
        if (!strcmp(arg, "--csv") || !strcmp(arg, "--report")) {
            if (i + 1 >= argc) { fprintf(stderr, "Option %s needs a value.\n", arg); return 1; }
            if (!strcmp(arg, "--csv")) cli->csv_path = argv[++i]; else cli->report_path = argv[++i]; continue;
        }
        if (!strcmp(arg, "--min") || !strcmp(arg, "--top")) {
            if (i + 1 >= argc) { fprintf(stderr, "Option %s needs a value.\n", arg); return 1; }
            value = argv[++i];
            if (!strcmp(arg, "--min")) { if (parse_level(value, &cli->min_level) != 0) { fprintf(stderr, "Unknown level '%s' (use none, low, medium, high).\n", value); return 1; } }
            /* strtol: parse the --top value as a long integer. */
            else { n = strtol(value, &end, 10); if (*value == '\0' || *end != '\0' || n < 1) { fprintf(stderr, "--top needs a positive number, got '%s'.\n", value); return 1; } cli->top = n; }
            continue;
        }
        if (arg[0] == '-' && arg[1] != '\0') { fprintf(stderr, "Unknown option: %s\n\n", arg); usage(stderr); return 1; }
        if (cli->target == NULL) cli->target = arg;
        else { fprintf(stderr, "Only one directory can be scanned at a time.\n"); return 1; }
    }
    return -1;
}

/* ---- Output helpers ---- */
/* Escape control characters in file names before printing. */
static void print_safe(const char *text)
{
    /* printf/putchar: print escaped text or one normal character. */
    for (; *text; text++) { unsigned char c = (unsigned char)*text; if (c < 0x20 || c == 0x7f) printf("\\x%02x", c); else putchar(c); }
}
/* Return the terminal color for a risk level. */
static const char *level_color(RiskLevel level)
{
    static const char *const colors[] = { "", "\033[0;36m", "\033[1;33m", "\033[1;31m" };
    return (unsigned)level < RISK_LEVEL_COUNT ? colors[level] : "";
}
/* Format uid and gid as user:group names. */
static void owner_text(char *out, size_t size, uid_t uid, gid_t gid)
{
    /* getpwuid/getgrgid: turn numeric IDs into user and group names. */
    const struct passwd *user = getpwuid(uid); const struct group *group = getgrgid(gid); char user_name[32], group_name[32];
    /* snprintf: write formatted text into a fixed-size buffer. */
    if (user) snprintf(user_name, sizeof user_name, "%s", user->pw_name); else snprintf(user_name, sizeof user_name, "%u", (unsigned)uid);
    if (group) snprintf(group_name, sizeof group_name, "%s", group->gr_name); else snprintf(group_name, sizeof group_name, "%u", (unsigned)gid);
    snprintf(out, size, "%s:%s", user_name, group_name);
}
/* Print one entry; --explain adds its score breakdown. */
static void print_entry(const AuditEntry *entry, const CliOptions *cli)
{
    char owner[80]; const char *color = cli->color ? level_color(entry->risk.level) : "", *reset = cli->color ? COLOR_RESET : "";
    owner_text(owner, sizeof owner, entry->uid, entry->gid);
    printf("%s%-6s%s %3d  %s  %-14s ", color, risk_level_name(entry->risk.level), reset, entry->risk.score, entry->perm.symbolic, owner);
    print_safe(entry->path); putchar('\n');
    if (cli->explain) { RiskFactor factors[RISK_MAX_FACTORS]; int count = 0; audit_entry_explain(entry, factors, RISK_MAX_FACTORS, &count);
        for (int i = 0; i < count; i++) printf("         %-4s %+4d  %s\n", factors[i].code, factors[i].points, factors[i].description); }
}
/* Print risk totals, level counts, and rule hits. */
static void print_summary(const AuditResult *r)
{
    const RiskSummary *s = &r->summary; int header_printed = 0;
    printf("\n=== Risk Summary ===\nTarget           : "); print_safe(r->root);
    printf("\nEntries assessed : %ld (files %ld, directories %ld, symlinks %ld, other %ld)\n", s->total, r->files, r->directories, r->symlinks, r->others);
    printf("Unreadable paths : %ld\n", r->errors);
    for (int i = 0; i < AUDIT_PSEUDO_COUNT; i++) if (r->pseudo_skipped[i]) printf("Skipped          : %s (kernel view, use --include-pseudo to scan it)\n", audit_pseudo_dirs[i]);
    printf("Risk levels:\n"); for (int level = RISK_LEVEL_COUNT - 1; level >= 0; level--) printf("  %-7s %ld\n", risk_level_name((RiskLevel)level), s->level_count[level]);
    printf("Dangerous (MEDIUM + HIGH): %ld\nOverall risk: %s (highest score %d)\n", s->dangerous, risk_level_name(s->overall), s->max_score);
    for (int i = 0; i < RISK_RULE_COUNT; i++) if (s->rule_hits[i]) { if (!header_printed) { printf("Findings by rule:\n"); header_printed = 1; } printf("  %-5s %-45s %ld\n", risk_rules[i].rule_id, risk_rules[i].label, s->rule_hits[i]); }
    if (s->unknown_rule_hits > 0) { if (!header_printed) printf("Findings by rule:\n"); printf("  %-5s %-45s %ld\n", "?", "Rules not in the risk table", s->unknown_rule_hits); }
    if (r->cancelled) printf("\nThe scan was cancelled: these results are partial.\n");
    if (r->out_of_memory) printf("\nThe scan ran out of memory: these results are partial.\n");
}

/* ---- Program entry point ---- */
/* Run the command-line scanner. */
int main(int argc, char **argv)
{
    CliOptions cli; char typed[PATH_MAX]; int status = parse_args(argc, argv, &cli);
    if (status >= 0) return status;
    /* Ask for a directory when none was given on the command line. */
    /* fgets: read one line of input from the keyboard. */
    if (cli.target == NULL) { printf("Enter target directory path: "); if (fgets(typed, sizeof typed, stdin) == NULL) { fprintf(stderr, "Failed to read input path.\n"); return 1; }
        /* strcspn: find the first newline so it can be removed. */
        typed[strcspn(typed, "\r\n")] = '\0'; cli.target = typed; }
    AuditOptions options = { .store_clean = (cli.min_level == RISK_NONE), .verbose = cli.verbose, .include_pseudo_fs = cli.include_pseudo }; AuditResult result;
    /* errno: system error number; strerror: turn that number into text. */
    if (audit_scan(cli.target, &options, &result) != 0) { fprintf(stderr, "Cannot scan '%s': %s\n", cli.target, strerror(errno)); return 1; }
    audit_sort_by_risk(&result); printf("File Permission Auditor - Risk Assessment\n\n");
    /* Count matching entries, then print them up to --top. */
    size_t listed = 0, matching = 0;
    for (size_t i = 0; i < result.count; i++) {
        if (result.entries[i].risk.level < cli.min_level) continue;
        matching++; if (cli.top <= 0 || listed < (size_t)cli.top) { print_entry(&result.entries[i], &cli); listed++; }
    }
    if (matching == 0) printf("Nothing to list at level %s or above.\n", risk_level_name(cli.min_level));
    else if (listed < matching) printf("... %zu more not shown (use a larger --top)\n", matching - listed);
    print_summary(&result);
    /* Write optional CSV and text reports. */
    int report_status = 0; const char *paths[] = { cli.csv_path, cli.report_path };
    for (int i = 0; i < 2; i++) if (paths[i] != NULL) {
        int failed = i ? report_write_text(&result, paths[i]) : report_write_csv(&result, paths[i]);
        if (failed != 0) { fprintf(stderr, i ? "Cannot write report '%s': %s\n" : "Cannot write CSV '%s': %s\n", paths[i], strerror(errno)); report_status = 1; }
        else printf(i ? "Text report: %s (%zu entries)\n" : "CSV report: %s (%zu entries)\n", paths[i], result.count);
    }
    audit_free(&result);
    return report_status;
}
