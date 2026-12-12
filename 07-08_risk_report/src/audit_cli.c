/*
 * Command-line front end for the integrated scan (Persons 1-8).
 *
 *   audit.exe [options] <directory>
 *
 * It is also a small demo of how Person 8 (report) and Persons 9/10 (GUI)
 * read an AuditResult.
 */
#define _XOPEN_SOURCE 700   /* needed by detection.h with -std=c17 */

#include <ctype.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "audit.h"
#include "report.h"           /* Person 8: CSV + text report */

#define COLOR_RESET "\033[0m"

typedef struct {
    const char *target;
    RiskLevel   min_level;    /* list entries at or above this level */
    long        top;          /* 0 = list all */
    int         explain;
    int         color;
    int         verbose;
    int         include_pseudo;
    const char *csv_path;     /* Person 8: --csv FILE */
    const char *report_path;  /* Person 8: --report FILE */
} CliOptions;

static void usage(FILE *out)
{
    fprintf(out,
        "File Permission Auditor - scan a folder and rate every file's risk\n"
        "\n"
        "Usage: audit.exe [options] <directory>\n"
        "\n"
        "  --min LEVEL   list only entries at or above LEVEL: none, low, medium, high\n"
        "                (default: low)\n"
        "  --all         same as --min none (also lists clean files)\n"
        "  --top N       list only the N riskiest entries\n"
        "  --explain     show how each score was calculated\n"
        "  --csv FILE    write all stored entries to a CSV file (Person 8)\n"
        "  --report FILE write a text report: Scan Summary + per-file details (Person 8)\n"
        "                Both files contain every stored entry, whatever --min/--top\n"
        "                shows on screen; use --all to include clean files too.\n"
        "  --include-pseudo  also scan /proc and /sys (skipped by default: the kernel\n"
        "                makes many of their files world-writable on purpose)\n"
        "  --no-color    plain output (colors are only used on a terminal)\n"
        "  -v            print every unreadable path to stderr\n"
        "  -h, --help    this help\n");
}

static int same_text(const char *a, const char *b)
{
    for (; *a && *b; a++, b++)
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
    return *a == '\0' && *b == '\0';
}

static int parse_level(const char *text, RiskLevel *level)
{
    for (int i = 0; i < RISK_LEVEL_COUNT; i++) {
        if (same_text(text, risk_level_name((RiskLevel)i))) {
            *level = (RiskLevel)i;
            return 0;
        }
    }
    return -1;
}

/* Returns -1 to keep going, or the exit code to stop with. */
static int parse_args(int argc, char **argv, CliOptions *cli)
{
    memset(cli, 0, sizeof *cli);
    cli->min_level = RISK_LOW;
    cli->color = isatty(STDOUT_FILENO) && getenv("NO_COLOR") == NULL;

    const char *term = getenv("TERM");
    if (term != NULL && strcmp(term, "dumb") == 0)
        cli->color = 0;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];

        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(arg, "--all") == 0) {
            cli->min_level = RISK_NONE;
        } else if (strcmp(arg, "--explain") == 0) {
            cli->explain = 1;
        } else if (strcmp(arg, "--include-pseudo") == 0) {
            cli->include_pseudo = 1;
        } else if (strcmp(arg, "--no-color") == 0) {
            cli->color = 0;
        } else if (strcmp(arg, "-v") == 0) {
            cli->verbose = 1;
        } else if (strcmp(arg, "--csv") == 0 || strcmp(arg, "--report") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Option %s needs a value.\n", arg);
                return 1;
            }
            if (strcmp(arg, "--csv") == 0)
                cli->csv_path = argv[++i];
            else
                cli->report_path = argv[++i];
        } else if (strcmp(arg, "--min") == 0 || strcmp(arg, "--top") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Option %s needs a value.\n", arg);
                return 1;
            }
            const char *value = argv[++i];

            if (strcmp(arg, "--min") == 0) {
                if (parse_level(value, &cli->min_level) != 0) {
                    fprintf(stderr, "Unknown level '%s' (use none, low, medium, high).\n", value);
                    return 1;
                }
            } else {
                char *end = NULL;
                long n = strtol(value, &end, 10);

                if (*value == '\0' || *end != '\0' || n < 1) {
                    fprintf(stderr, "--top needs a positive number, got '%s'.\n", value);
                    return 1;
                }
                cli->top = n;
            }
        } else if (arg[0] == '-' && arg[1] != '\0') {
            fprintf(stderr, "Unknown option: %s\n\n", arg);
            usage(stderr);
            return 1;
        } else if (cli->target == NULL) {
            cli->target = arg;
        } else {
            fprintf(stderr, "Only one directory can be scanned at a time.\n");
            return 1;
        }
    }
    return -1;
}

/* File names are controlled by whoever created the file. Never send raw
   control characters to the terminal (an escape sequence in a name could
   rewrite the screen), so print them as \xNN. */
static void print_safe(const char *text)
{
    for (; *text; text++) {
        unsigned char c = (unsigned char)*text;

        if (c < 0x20 || c == 0x7f)
            printf("\\x%02x", c);
        else
            putchar(c);
    }
}

static const char *level_color(RiskLevel level)
{
    switch (level) {
        case RISK_HIGH:   return "\033[1;31m";
        case RISK_MEDIUM: return "\033[1;33m";
        case RISK_LOW:    return "\033[0;36m";
        default:          return "";
    }
}

static void owner_text(char *out, size_t size, uid_t uid, gid_t gid)
{
    const struct passwd *user = getpwuid(uid);
    const struct group *group = getgrgid(gid);
    char user_name[32], group_name[32];

    if (user != NULL)
        snprintf(user_name, sizeof user_name, "%s", user->pw_name);
    else
        snprintf(user_name, sizeof user_name, "%u", (unsigned)uid);

    if (group != NULL)
        snprintf(group_name, sizeof group_name, "%s", group->gr_name);
    else
        snprintf(group_name, sizeof group_name, "%u", (unsigned)gid);

    snprintf(out, size, "%s:%s", user_name, group_name);
}

static void print_entry(const AuditEntry *entry, const CliOptions *cli)
{
    char owner[80];
    const char *color = cli->color ? level_color(entry->risk.level) : "";
    const char *reset = cli->color ? COLOR_RESET : "";

    owner_text(owner, sizeof owner, entry->uid, entry->gid);

    printf("%s%-6s%s %3d  %s  %-14s ",
           color, risk_level_name(entry->risk.level), reset,
           entry->risk.score, entry->perm.symbolic, owner);
    print_safe(entry->path);
    putchar('\n');

    if (cli->explain) {
        RiskFactor factors[RISK_MAX_FACTORS];
        int count = 0;

        audit_entry_explain(entry, factors, RISK_MAX_FACTORS, &count);
        for (int i = 0; i < count; i++)
            printf("         %-4s %+4d  %s\n",
                   factors[i].code, factors[i].points, factors[i].description);
    }
}

static void print_summary(const AuditResult *r)
{
    const RiskSummary *s = &r->summary;

    printf("\n=== Risk Summary ===\n");
    printf("Target           : ");
    print_safe(r->root);
    printf("\n");
    printf("Entries assessed : %ld (files %ld, directories %ld, symlinks %ld, other %ld)\n",
           s->total, r->files, r->directories, r->symlinks, r->others);
    printf("Unreadable paths : %ld\n", r->errors);

    for (int i = 0; i < AUDIT_PSEUDO_COUNT; i++)
        if (r->pseudo_skipped[i])
            printf("Skipped          : %s (kernel view, use --include-pseudo to scan it)\n",
                   audit_pseudo_dirs[i]);

    printf("Risk levels:\n");
    for (int level = RISK_LEVEL_COUNT - 1; level >= 0; level--)
        printf("  %-7s %ld\n", risk_level_name((RiskLevel)level), s->level_count[level]);

    printf("Dangerous (MEDIUM + HIGH): %ld\n", s->dangerous);
    printf("Overall risk: %s (highest score %d)\n",
           risk_level_name(s->overall), s->max_score);

    int header_printed = 0;

    for (int i = 0; i < RISK_RULE_COUNT; i++) {
        if (s->rule_hits[i] == 0)
            continue;
        if (!header_printed) {
            printf("Findings by rule:\n");
            header_printed = 1;
        }
        printf("  %-5s %-45s %ld\n",
               risk_rules[i].rule_id, risk_rules[i].label, s->rule_hits[i]);
    }
    if (s->unknown_rule_hits > 0) {
        if (!header_printed)
            printf("Findings by rule:\n");
        printf("  %-5s %-45s %ld\n", "?", "Rules not in the risk table", s->unknown_rule_hits);
    }

    if (r->cancelled)
        printf("\nThe scan was cancelled: these results are partial.\n");
    if (r->out_of_memory)
        printf("\nThe scan ran out of memory: these results are partial.\n");
}

int main(int argc, char **argv)
{
    CliOptions cli;
    char typed[PATH_MAX];
    int status = parse_args(argc, argv, &cli);

    if (status >= 0)
        return status;

    if (cli.target == NULL) {       /* same behaviour as the team's scanner */
        printf("Enter target directory path: ");
        if (fgets(typed, sizeof typed, stdin) == NULL) {
            fprintf(stderr, "Failed to read input path.\n");
            return 1;
        }
        typed[strcspn(typed, "\r\n")] = '\0';
        cli.target = typed;
    }

    AuditOptions options = {
        .store_clean = (cli.min_level == RISK_NONE),
        .verbose = cli.verbose,
        .include_pseudo_fs = cli.include_pseudo,
    };
    AuditResult result;

    if (audit_scan(cli.target, &options, &result) != 0) {
        fprintf(stderr, "Cannot scan '%s': %s\n", cli.target, strerror(errno));
        return 1;
    }

    audit_sort_by_risk(&result);

    printf("File Permission Auditor - Risk Assessment\n\n");

    size_t listed = 0, matching = 0;

    for (size_t i = 0; i < result.count; i++)
        if (result.entries[i].risk.level >= cli.min_level)
            matching++;

    for (size_t i = 0; i < result.count; i++) {
        if (result.entries[i].risk.level < cli.min_level)
            continue;
        if (cli.top > 0 && listed >= (size_t)cli.top)
            break;
        print_entry(&result.entries[i], &cli);
        listed++;
    }

    if (matching == 0)
        printf("Nothing to list at level %s or above.\n", risk_level_name(cli.min_level));
    else if (listed < matching)
        printf("... %zu more not shown (use a larger --top)\n", matching - listed);

    print_summary(&result);

    /* Person 8: the files contain every stored entry, whatever the
       on-screen --min/--top filter showed. */
    int report_status = 0;
    if (cli.csv_path != NULL) {
        if (report_write_csv(&result, cli.csv_path) != 0) {
            fprintf(stderr, "Cannot write CSV '%s': %s\n",
                    cli.csv_path, strerror(errno));
            report_status = 1;
        } else {
            printf("CSV report: %s (%zu entries)\n", cli.csv_path, result.count);
        }
    }
    if (cli.report_path != NULL) {
        if (report_write_text(&result, cli.report_path) != 0) {
            fprintf(stderr, "Cannot write report '%s': %s\n",
                    cli.report_path, strerror(errno));
            report_status = 1;
        } else {
            printf("Text report: %s (%zu entries)\n", cli.report_path, result.count);
        }
    }

    audit_free(&result);
    return report_status;
}
