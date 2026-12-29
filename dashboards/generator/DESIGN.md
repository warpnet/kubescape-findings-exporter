# DESIGN.md

The design system of the Vulnerabilities and Posture dashboards. Any new or changed panel follows it, so a person
who knows one dashboard can read the other. How to build and check a dashboard is in [README.md](README.md). The
tokens and components below exist as code in [`lib.py`](lib.py): use those, not a copy.

The style is modelled on Kubescape's Headlamp plugin: a verdict first, then
the few numbers that matter, then lists that say what to do, in colours that mean the same thing everywhere.

## Principles

1. **One question per dashboard, one per tab.** The first tab answers "is something wrong, and what do I do now?" in
   one look. The other tabs zoom in (Workloads, CVEs, Images, ...) and the last one holds trends and data health.
1. **Verdict first.** Every dashboard opens with a coloured status card that says the state in words ("Action needed:
   2 workloads", "No action needed") and links to the detail.
1. **Agree with the alerts.** A verdict reads `ALERTS` (the same rules Alertmanager uses), never its own thresholds.
   Wherever the dashboard says "since yesterday" or counts something, the list it links to shows the same rows.
1. **Actionable lists, riskiest first.** Tables sort by what needs attention (critical alert, exploited, exposed,
   severity), then alphabetically. Each row says why it is there (chips) and what fixes it (the fixed version).
1. **Every tab explains itself.** A text panel at the top of each tab (full width) says in one or two sentences what
   the tab shows and what its controls do. Every panel has a description (the ⓘ) with the rule behind its numbers:
   thresholds, what is counted, what is left out.
1. **Quiet when fine.** Zero is grey, not green or red. Colour is for state, not decoration.
1. **Honest about data.** When data is missing or old the dashboard says so ("Data not current", "No data from …:
   nothing to compare with", "as of … UTC") instead of showing an empty or misleading table.

## Colour

Colours are fixed tokens; never introduce a new shade for an existing meaning.

### Status

| Token | Hex | Meaning |
|---|---|---|
| Red | `#E02F44` | Broken now, act now: a critical alert, exposed, on KEV, "new image" brought a CVE |
| Amber | `#FF9830` | Attention, a warning: needs work within days, EPSS ≥ 10%, newly loaded |
| Green | `#56A64B` | Fine, fixed, a fix exists: "No action needed", fixed versions, resolved |
| Neutral | `#6E6E6E` | Unknown, not yet, no data, zero, informational: "Data not current", "Pending", "new workload", "not loaded" |
| Light grey | `#8E8E8E` | Low severity |
| Blue | `#3274D9` | A fact, not a judgement: exposure (public, restricted) |

### Severity (Kubescape's Headlamp plugin)

| Severity | Hex |
|---|---|
| Critical | `#8F3BB8` (purple) |
| High | `#E02F44` (red) |
| Medium | `#FF9830` (orange) |
| Low | `#8E8E8E` (grey) |

A tinted variant (the hex plus `33`, 20% opacity, with the number in the full colour) marks "all" next to a solid
"loaded" value.

## Layout

- v2 `TabsLayout`; each tab a `GridLayout` of 24 columns.
- Row 1 of every tab after the first: the explanation text panel, `x 0, y 0, width 24`, height 2 or 3 (enough that
  it never clips). The first tab may open with the verdict instead.
- First tab, top row: the verdict banner (width 11) with smaller status cards next to it (Exposure status, All
  clusters), height 5. Then a row of big numbers or a funnel, then the to-do lists, then the rest.
- Tab titles are nouns in sentence case (`Overview`, `Changes`, `Trends and data`); the slug (`?dtab=changes`) is the
  title in lower case with dashes, and links use it.
- Panel titles are short and say what the panel lists ("To do today", "Changed since yesterday"), not the metric.
- The time picker is shown. Instant queries evaluate at the end of the range, so every tab shows the state at that
  moment; trend panels that ignore the picker say so (`timeFrom` override and their description).

## Components

All HTML is built in SQL expressions and shown in markdown table cells (`cellOptions.type: markdown`,
`dynamicHeight: true`, `noValue: " "`, `filterable: false`).

### Verdict banner

A coloured card: headline 24px/600, a sub-line 13px of linked counts joined with " · ", and a right-hand column 12px
(freshness, feed dates, "since yesterday", "as of … UTC"). Background is the status token: red (a critical alert
fires), amber (a warning), neutral "Pending: N workloads" (no alert fires yet but one is pending: it fires after its
`for` if the condition stays; the sub-line names the categories without links), green (nothing fires or is pending),
neutral "Data not current" (the exporter or scan fails). Green means "checked and nothing to do", never "nothing has
fired yet"; the neutral states differ in their words.

```html
<div style="display:flex;gap:16px;align-items:center;background:#E02F44;color:#fff;padding:14px 18px;
  border-radius:8px;min-height:120px;box-sizing:border-box">
  <div style="width:74%"><div style="font-size:24px;font-weight:600">Action needed: 2 workloads</div>
    <div style="font-size:13px;margin-top:4px"><a style="color:#fff;text-decoration:underline" href="…">1 exposed
    with a KEV CVE</a> · …</div></div>
  <div style="width:26%;text-align:right;font-size:12px">updated 3 min ago<br>EPSS 17 Nov · KEV 16 Nov</div>
</div>
```

Without a right-hand column the text takes the full width. Status cards next to the verdict use the same card with a
shield icon (`<img src="data:image/svg+xml,…">`, never inline `<svg>`).

### Big numbers (tiles)

A row of up to four numbers, each 30px/600 in its token colour when above zero and neutral grey at zero, with a 13px
label under it. Tiles count; they do not filter. A table narrows with its own column filters (a plain-value column
such as Change or Reason), never with a hidden variable set by a link: that variable stays in the URL, follows the
user to other tabs and narrows a table under filters that say otherwise (2026-11-19: "alert-relevant only" under
Show all).

### Chips

Inline status labels: `border-radius:10px;padding:1px 9px;font-size:12px;font-weight:600;margin-right:4px`, white
text on the token colour (or outlined: `border:1px solid <colour>;color:<colour>`). Text uses `&nbsp;` so a chip never
breaks. Wording is lower case and short: `public`, `restricted`, `KEV · ransomware`, `EPSS 93%`, `fixable critical`,
`no fix`, `init`, `loaded`.

A chip that people need to filter on is not HTML: return plain text and use Grafana's **pill** cell with a value
mapping per value (`custom.cellOptions.type: pill`, `filterable: true`). A comma-separated value
(`on KEV,fix available`) gives one pill per value. Severity is always such a pill (`Critical`, `High`, `Medium` from
the values `critical`, `high`, `medium`), so its column filter and sorting work.

### Severity bars

Critical, high and medium counts as one segmented bar (`border-radius 4px` on the outer ends, min-width 34px per
segment): solid severity colours for loaded counts, tinted with coloured numbers for all; "-" on a 20%
neutral segment for zero.

### Fix

`package installed → fixed`: the package in monospace 12px, the installed version on a 20% neutral box, a green arrow
and the fixed version on a green box; `no fix` as a neutral chip. The fixed version is the smallest one above the
installed version (Grype lists one per release line). Two packages, then "+N more".

### Funnel

Columns of a big number, a label with the drop from the previous step (`−57%`), a bar with its share of the first
step in severity colours, and a 12px sub-line (`3 critical · 4 high · 5 with a fix`). Each step is a subset of the one
before.

### State timeline

For "what happened to this over time" instead of several line graphs. Colour mode `fixed` with value mappings (the
`thresholds` mode ignores mappings), states in the status tokens, the worst state the highest value.

## Tables

- Names (workload, CVE, image, namespace) are plain text with a Grafana data link to the tab that shows them, never
  an HTML link: plain text keeps the column filter and sorting usable.
- Workload shows as `namespace/workload`; hidden `ns` and `wl` columns feed its data link.
- Columns with HTML have no column filter; columns people filter on are plain values or pills.
- Empty states say what was looked for: "Nothing to upgrade", "No loaded critical or high CVEs", "Nothing changed, or
  nothing matches the filter shown above". Blank cells show nothing, not the table's empty text.
- Text that looks like a number (`6.0`) gets `unit: string`. Percentages (EPSS) use `percentunit` with the amber
  threshold at the alert's value.
- Counts are unique (one CVE in four packages is one CVE), and descriptions say what is counted.

## Links

- A link keeps the cluster, the other variables and the time range: data links and HTML links carry
  `${__url_time_range}`, or build on `${__url.params}` (which already holds `from` and `to`).
- Links between tabs use `?dtab=<slug>`; links between dashboards use the dashboard link at the top (`keepTime: true`)
  and pass the shared variables (cluster, namespace).
- An HTML link on a coloured background is white and underlined; elsewhere it is the default link colour.

## Words

- English, sentence case, no exclamation marks. Say what to do or what is true: "Action needed", "No action needed",
  "Data not current", "Nothing changed since yesterday".
- Times in the panels are UTC (SQL expressions work in UTC) and say so; relative times are rounded ("updated 3 min
  ago", "2.0 hours").
- Use the same word for the same thing on every tab: "loaded" (not "relevant" or "in use") for packages loaded at
  runtime, "exposed" for reachable from outside the cluster, "fixed" for a version with the fix.
