/*
 * Report Generator - Task 4, Person 8.
 *
 *   Input : an AuditResult from audit_scan() (Persons 1-7).
 *   Output: a CSV file (one row per stored entry) and a human-readable
 *           text report (Scan Summary + one section per file).
 *
 * The CSV follows the rules in RISK_ASSESSMENT.md section 4:
 *   - every field is quoted, a quote inside a field is doubled;
 *   - a field that starts with '=', '+', '-' or '@' gets a leading "'",
 *     so a spreadsheet never runs it as a formula;
 *   - control characters in a file name are written as \xNN, so one file
 *     is always exactly one CSV row and one report section.
 *
 * Both writers take the entries in the order they are stored in the
 * result. Call audit_sort_by_risk() first to get highest score first.
 * The CSV contains exactly the stored entries: by default only entries
 * with findings; with options.store_clean = 1 (the CLI --all) clean
 * files are included too.
 *
 * Every .c file that includes this header needs this line before any
 * #include (audit.h asks for it, otherwise -std=c17 fails):
 *     #define _XOPEN_SOURCE 700
 */
#ifndef REPORT_H
#define REPORT_H

#include <stdio.h>

#include "audit.h"

/* CSV columns, in order:
 *   path,type,permissions_symbolic,permissions_octal,uid,gid,size,
 *   score,level,rule_ids,findings,recommendations
 * rule_ids / findings / recommendations join several findings with "; ".
 * Returns 0 on success, -1 on error (errno says why: bad path, no
 * permission to write, disk full, ...). */
int report_write_csv(const AuditResult *result, const char *path);
int report_write_csv_fp(const AuditResult *result, FILE *out);

/* Text report: Scan Summary, findings by rule, then one section per
 * stored entry with its permissions, findings and score breakdown.
 * Same return convention as report_write_csv(). */
int report_write_text(const AuditResult *result, const char *path);
int report_write_text_fp(const AuditResult *result, FILE *out);

#endif
