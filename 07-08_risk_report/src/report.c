/*
 * Task 4 - Person 8: Report Generator.
 *
 *   CSV  : report_write_csv()  - one row per stored entry, safe to open
 *          in a spreadsheet (quoted fields, formula-injection guard,
 *          control characters as \xNN).
 *   Text : report_write_text() - Scan Summary + one section per file
 *          with its findings and the score breakdown (Person 7).
 */
#define _XOPEN_SOURCE 700   /* needed by audit.h with -std=c17 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "report.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* ---- shared helpers ------------------------------------------------- */

static const char *type_name(DetType type)
{
    switch (type) {
        case TYPE_FILE:      return "file";
        case TYPE_DIRECTORY: return "directory";
        case TYPE_SYMLINK:   return "symlink";
        default:             return "other";
    }
}

/* Write text to a FILE with control characters as \xNN, so a hostile
   file name can never rewrite a terminal or break a report line. */
static void write_safe(FILE *out, const char *text)
{
    if (text == NULL)
        return;
    for (; *text; text++) {
        unsigned char c = (unsigned char)*text;
        if (c < 0x20 || c == 0x7f)
            fprintf(out, "\\x%02x", c);
        else
            fputc(c, out);
    }
}

/* One CSV field, always quoted. A quote inside is doubled. A field
   starting with '=', '+', '-' or '@' gets a leading "'" inside the
   quotes, so a spreadsheet never runs the cell as a formula. */
static void write_csv_field(FILE *out, const char *text)
{
    if (text == NULL)
        text = "";

    fputc('"', out);
    if (text[0] == '=' || text[0] == '+' || text[0] == '-' || text[0] == '@')
        fputc('\'', out);
    for (; *text; text++) {
        unsigned char c = (unsigned char)*text;
        if (c == '"')
            fputs("\"\"", out);
        else if (c < 0x20 || c == 0x7f)
            fprintf(out, "\\x%02x", c);
        else
            fputc(c, out);
    }
    fputc('"', out);
}

/* Join the findings' rule ids / titles / recommendations with "; ".
   Titles and recommendations are fixed strings from the Detection
   Engine, so a 4 KiB buffer fits them (12 findings at most). */
static void join_findings(const AuditEntry *entry, int which,
                          char *out, size_t size)
{
    out[0] = '\0';
    for (int i = 0; i < entry->finding_count; i++) {
        const Finding *f = entry->findings[i];
        const char *text = "";

        if (f != NULL) {
            if (which == 0)
                text = f->rule_id ? f->rule_id : "";
            else if (which == 1)
                text = f->title ? f->title : "";
            else
                text = f->recommendation ? f->recommendation : "";
        }
        if (i > 0)
            strncat(out, "; ", size - strlen(out) - 1);
        strncat(out, text, size - strlen(out) - 1);
    }
}

static void write_summary_fp(const AuditResult *r, FILE *out)
{
    const RiskSummary *s = &r->summary;

    fprintf(out, "Target: ");
    write_safe(out, r->root);
    fprintf(out, "\n");
    fprintf(out, "Entries assessed: %ld (files %ld, directories %ld, symlinks %ld, other %ld)\n",
            s->total, r->files, r->directories, r->symlinks, r->others);
    fprintf(out, "Unreadable paths: %ld\n", r->errors);

    for (int i = 0; i < AUDIT_PSEUDO_COUNT; i++)
        if (r->pseudo_skipped[i])
            fprintf(out, "Skipped: %s (kernel view, use --include-pseudo to scan it)\n",
                    audit_pseudo_dirs[i]);

    fprintf(out, "Risk levels:\n");
    for (int level = RISK_LEVEL_COUNT - 1; level >= 0; level--)
        fprintf(out, "  %-7s %ld\n", risk_level_name((RiskLevel)level),
                s->level_count[level]);

    fprintf(out, "Dangerous (MEDIUM + HIGH): %ld\n", s->dangerous);
    fprintf(out, "Overall risk: %s (highest score %d)\n",
            risk_level_name(s->overall), s->max_score);

    int header_printed = 0;
    for (int i = 0; i < RISK_RULE_COUNT; i++) {
        if (s->rule_hits[i] == 0)
            continue;
        if (!header_printed) {
            fprintf(out, "Findings by rule:\n");
            header_printed = 1;
        }
        fprintf(out, "  %-5s %-45s %ld\n",
                risk_rules[i].rule_id, risk_rules[i].label, s->rule_hits[i]);
    }
    if (s->unknown_rule_hits > 0) {
        if (!header_printed)
            fprintf(out, "Findings by rule:\n");
        fprintf(out, "  %-5s %-45s %ld\n", "?",
                "Rules not in the risk table", s->unknown_rule_hits);
    }

    if (r->cancelled)
        fprintf(out, "Note: the scan was cancelled, these results are partial.\n");
    if (r->out_of_memory)
        fprintf(out, "Note: the scan ran out of memory, these results are partial.\n");
}

/* ---- CSV ------------------------------------------------------------ */

int report_write_csv_fp(const AuditResult *result, FILE *out)
{
    if (result == NULL || out == NULL) {
        errno = EINVAL;
        return -1;
    }

    fprintf(out, "\"path\",\"type\",\"permissions_symbolic\",\"permissions_octal\","
                 "\"uid\",\"gid\",\"size\",\"score\",\"level\","
                 "\"rule_ids\",\"findings\",\"recommendations\"\n");

    char joined[4096];
    for (size_t i = 0; i < result->count; i++) {
        const AuditEntry *e = &result->entries[i];

        write_csv_field(out, e->path);
        fputc(',', out);
        write_csv_field(out, type_name(e->type));
        fputc(',', out);
        write_csv_field(out, e->perm.symbolic);
        fputc(',', out);
        char octal[8];
        snprintf(octal, sizeof octal, "%04o", (unsigned)(e->mode & 07777));
        write_csv_field(out, octal);
        fputc(',', out);
        char num[32];
        snprintf(num, sizeof num, "%u", (unsigned)e->uid);
        write_csv_field(out, num);
        fputc(',', out);
        snprintf(num, sizeof num, "%u", (unsigned)e->gid);
        write_csv_field(out, num);
        fputc(',', out);
        snprintf(num, sizeof num, "%lld", (long long)e->size);
        write_csv_field(out, num);
        fputc(',', out);
        snprintf(num, sizeof num, "%d", e->risk.score);
        write_csv_field(out, num);
        fputc(',', out);
        write_csv_field(out, risk_level_name(e->risk.level));
        fputc(',', out);
        join_findings(e, 0, joined, sizeof joined);
        write_csv_field(out, joined);
        fputc(',', out);
        join_findings(e, 1, joined, sizeof joined);
        write_csv_field(out, joined);
        fputc(',', out);
        join_findings(e, 2, joined, sizeof joined);
        write_csv_field(out, joined);
        fputc('\n', out);
    }

    if (ferror(out)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

int report_write_csv(const AuditResult *result, const char *path)
{
    if (result == NULL || path == NULL) {
        errno = EINVAL;
        return -1;
    }
    FILE *out = fopen(path, "w");
    if (out == NULL)
        return -1;
    int rc = report_write_csv_fp(result, out);
    if (fclose(out) != 0 && rc == 0)
        rc = -1;
    return rc;
}

/* ---- text report ---------------------------------------------------- */

int report_write_text_fp(const AuditResult *result, FILE *out)
{
    if (result == NULL || out == NULL) {
        errno = EINVAL;
        return -1;
    }

    fprintf(out, "File Permission Auditor - Scan Report\n\n");
    fprintf(out, "== Scan Summary ==\n");
    write_summary_fp(result, out);

    fprintf(out, "\n== Findings ==\n");
    if (result->count == 0) {
        fprintf(out, "No files with findings.\n");
    }
    for (size_t i = 0; i < result->count; i++) {
        const AuditEntry *e = &result->entries[i];

        fprintf(out, "\n[%s %d] ", risk_level_name(e->risk.level), e->risk.score);
        write_safe(out, e->path);
        fprintf(out, "\n");
        fprintf(out, "  Permissions: %s (%04o)  Owner: %u:%u  Size: %lld\n",
                e->perm.symbolic, (unsigned)(e->mode & 07777),
                (unsigned)e->uid, (unsigned)e->gid, (long long)e->size);
        for (int k = 0; k < e->finding_count; k++) {
            const Finding *f = e->findings[k];
            if (f == NULL)
                continue;
            fprintf(out, "  %s %s\n",
                    f->rule_id ? f->rule_id : "?",
                    f->title ? f->title : "");
            if (f->reason != NULL)
                fprintf(out, "    Why: %s\n", f->reason);
            if (f->recommendation != NULL)
                fprintf(out, "    Fix: %s\n", f->recommendation);
        }
        RiskFactor factors[RISK_MAX_FACTORS];
        int count = 0;
        audit_entry_explain(e, factors, RISK_MAX_FACTORS, &count);
        fprintf(out, "  Score:");
        for (int k = 0; k < count; k++)
            fprintf(out, " %s %+d", factors[k].code, factors[k].points);
        fprintf(out, " = %d\n", e->risk.score);
    }

    if (ferror(out)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

int report_write_text(const AuditResult *result, const char *path)
{
    if (result == NULL || path == NULL) {
        errno = EINVAL;
        return -1;
    }
    FILE *out = fopen(path, "w");
    if (out == NULL)
        return -1;
    int rc = report_write_text_fp(result, out);
    if (fclose(out) != 0 && rc == 0)
        rc = -1;
    return rc;
}
