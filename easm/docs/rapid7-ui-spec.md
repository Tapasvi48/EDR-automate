# Rapid7 Surface Command — UI Replication Specification

> **Single source of truth** for pixel-matching the Rapid7 Surface Command (Attack Surface
> Management / EASM) experience in our vanilla-JS + Tailwind SPA.
>
> Derived from 15 reference screenshots (`.research/r7/r7_1.png … r7_15.png`, frames from the
> Rapid7 video "How to Master External Attack Surface Management", presenter overlay ignored) plus
> Rapid7 public docs/marketing where noted. Screens 7, 9, 10 and 11 have **no screenshot** in the
> set; their specs are reconstructed from the project brief + Rapid7 public documentation and are
> flagged **[RECONSTRUCTED]** — treat layout as directional, verify against new captures when possible.
>
> All text strings below are **verbatim** from the sources (including Rapid7's own typos, e.g.
> "On-Premises" spelled "On-Premises", "Premises" — keep as shown).

---

## Global chrome — two distinct shells

Surface Command appears inside **two different app shells**. Both must be replicable.

### Shell A — Command Platform (screens 1–4)

Top-to-bottom:

1. **Video/global dark bar** — full-width dark charcoal `#2B2B2B` strip (in screenshots this is the
   video player title bar "How to Master External Attack Surface Management"; ignore for replication).
2. **Logo band** — white, ~56px tall. Left: app-grid icon (3×3 dots) + `RAPID7` wordmark
   (italic bold black "RAPID" + orange "7").
3. **Context bar** — light gray `#F5F6F7`, ~52px: `Command Platform` (semibold ~15px) + dark slate
   pill badge `EXPOSURE COMMAND ADVANCED` (bg `#3D4451`, white text, ~11px, letter-spacing 0.06em,
   uppercase, radius ~4px, padding 4px 10px) + workspace switcher `Mustafar (Global Lab)` with
   chevron-down.
4. **Left sidebar** — fixed width ≈ 250px, white bg, right hairline `#E4E6EB`:
   - Nav rows ~44px tall, icon (line style, 20px) + label ~15px, text `#17181C`.
   - **Active item**: light orange/peach bg `#FBE9E1`, **3px orange left border `#F04E23`**, text stays dark.
   - Expandable groups (chevron-right collapsed / chevron-down expanded): `Attack Surface` (expanded
     by default), `Risk`, `Compliance`, `Threat`, `Intelligence Hub`, `Automation`, `Reports`,
     `Administration`.
   - `Attack Surface` group children: `Overview`, `Assets`, `Identities`, `External Attack Surface`,
     `Workspace`. In screen 1 `Overview` is active (peach bg); in screens 2–4 `External Attack
     Surface` is active (peach bg). The group parent label `Attack Surface` is rendered **orange**
     when its section is active.
   - `Solutions` group label: ~12px gray uppercase-ish header, then product rows each with a small
     orange product glyph: `Surface Command`, `InsightVM`, `InsightCloudSec`, `InsightAppSec`,
     `InsightIDR`, `Threat Command`, `InsightConnect`, `InsightOps`.
5. **Content area** — bg very light gray `#F7F8F9`, padding ~32px left / 24px top; page title
   `Attack Surface` / `External Attack Surface` at ~28px semibold.

### Shell B — Surface Command standalone (screens 5–13)

1. **Logo band** — white, `RAPID7` wordmark only (no grid icon).
2. **Sidebar** (≈230px, white):
   - `‹ Back to Command Platform` (chevron-left + 14px semibold link).
   - Product header: `Attack Surface` (bold ~17px) with italic subtitle `Surface Command` (~12px gray italic).
   - Nav sections (group headers bold ~14px, items ~14px regular, indented ~12px):
     - `Overview`
     - `Dashboards` *(active in screens 13–15: peach pill bg)*
     - **Internal Attack Surface**: `Assets`, `Identities`
     - **External Attack Surface**: `Network Services`, `Certificates`, `Domains`, `IP Addresses`,
       `Vector Command` *(active item = peach bg `#FBE9E1` + orange left bar, e.g. `Import Feeds`
       in 5–6, `IP Addresses` in 7–10, `Network Services` in 12)*
     - **Queries**: `Workspace`, `Saved Queries`, `Reference Lists`
     - `Workflows` (unsectioned)
     - **Configurations**: `Connectors`, `Import Feeds`
3. Content bg light gray `#F7F8F9`.

**Vertical rail (both shells)**: at the far right edge, mid-viewport, a thin (~6px) multi-color
gradient pill (blue→orange) — the feedback/assist widget. Replicate as a static decorative element.

---

## 1) Attack Surface Overview — hero + priority actions + external cards (r7_1)

Page title: `Attack Surface` (~28px semibold, `#17181C`).

### 1.1 Hero card — "Your Attack Surface"

Full-width card, radius ~10px, very light warm gradient bg (white → pale peach `#FDF1EA` → faint
orange blur bottom-left `#F5C6A5` at ~30% opacity). Padding ~24px.

- **Header row**: orange geometric "surface" glyph icon (~22px) + `Your Attack Surface` (~20px,
  regular weight). Right side: `ⓘ Understanding your data` (gray ~13px link-with-info-icon) and a
  dark slate tooltip-style pill `Query your Attack Surface` (bg `#3D4451`, white ~12px, radius 4px).
- **Left stat block**: building icon + `63,765` (~30px bold) — implicitly "On-Premises Assets"
  count; cloud icon + `3,640` (~30px bold) — "Cloud Assets" count.
- **Ratio bar** (below the two numbers): full-width track (~10px tall, radius 5px) split
  ~94.7% orange `#F04E23` (left, rounded left cap) / ~5.3% dark rust `#8C3A1B` (right, rounded
  right cap), tiny white gap between segments. Labels under the bar ends: `On-Premises Assets`
  (left) / `Cloud Assets` (right), ~13px `#3C4048`.
- **Right stat trio** (3 equal columns, right-aligned on card): each = big number ~26px bold +
  label ~14px gray with trailing `›` chevron (clickable):
  - `67,405` / `Total Assets ›`
  - `43,696` / `Total Identities ›`
  - `95` / `Admin Identities ›`

### 1.2 Priority Actions band

- Section header row: `Priority Actions` (~20px semibold) left; right: button `View Dashboards`
  (secondary: white bg, hairline border, radius ~6px, ~13px text, padding 6px 14px).
- **3 equal cards** in a row, gap ~24px. Card: white, radius ~10px, hairline `#E4E6EB`, subtle
  shadow `0 1px 2px rgba(16,24,40,.05)`, padding ~24px:
  - Top row: orange line icon (~22px: monitor / cloud-outlined / person-outlined) + big number
    ~28px bold `#17181C` + gray label ~15px on same baseline:
    1. `28,081` `Assets without Endpoint Security` — body: `Install an endpoint security agent on these assets to complete coverage`
    2. `13,768` `Assets without a Vulnerability Scanner` — body: `Setup up vulnerability scans for full coverage` *(sic — "Setup up")*
    3. `53` `Admin Identities without MFA Enabled` — body: `Enable MFA for this group of users`
  - Body text ~14px `#3C4048`, 2 lines max.

### 1.3 External Attack Surface band

- Header row: `External Attack Surface` (~20px semibold) + right button `View All` (secondary, same style).
- **4 equal cards**, same card style, each: orange cloud/globe outline icon + number ~26px bold +
  gray label + one description line:
  1. `20,955` `Domains` — `Externally accessible domains and subdomains`
  2. `18,373` `IP Addresses` — `Externally accessible hosts`
  3. `1,174` `Certificates` — `SSL Certificates on external hosts`
  4. `4,617` `Services` — `Running services exposed on external hosts`

### 1.4 Footer band

Left: `Need assistance?` (~14px gray) + button `Contact your Platform Administrator` (secondary,
radius ~14px pill-ish). Right: `Thoughts on this experience?` + button `Give Feedback` (same pill style).

---

## 2) External Attack Surface → Seeds tab (r7_2)

Page title `External Attack Surface` (~28px). **Tab bar** directly under title (Shell A only):

| Tab | State |
|---|---|
| `Seeds` | active |
| `IPs & Domains` | inactive |
| `Network Services & Certificates` | inactive |
| `Vector Command` | inactive |

Tab style: ~16px text; inactive `#6B7280`; active `#17181C` semibold with **2px blue underline
`#2B4BF2`** flush to a full-width hairline separator; tab hit spacing ~40px; no pill bg.

### Seeds table card

White card, radius ~10px, hairline border. **Card header row** (padding 16px 20px):

- Left: `26 Seeds` (~18px semibold).
- Right cluster: search input (placeholder `Search...`, magnifier icon inside right — actually
  icon sits right-aligned inside field, ~200px wide, radius ~16px pill, hairline border) ·
  button `⟳ Refresh` (icon+label, white, hairline, radius ~6px) · button `Export ⌄` (split dropdown, same style).

**Table columns (verbatim, in order):**

| # | Header | Header extras | Cell content |
|---|---|---|---|
| 0 | — | checkbox (select-all in header) | 16px square checkbox |
| 1 | `Name` | funnel-filter icon + sort ↓ icon | seed link, indigo `#3B4CC0` (e.g. `amedia.no`, `yahoo.comgoogle.com`, `google.com`, `yooooo.co`, `tylertest.net`, `mycompany.com`, `test2.com`, `testt.co`, `hi.com`, `test.co`, `1.2.1.10/32`, `1.2.1.9/32`, `1.2.1.8/32`, `1.2.1.7/32`, `1.2.1.6/32`) |
| 2 | `Type` | funnel + sort | plain text `Domain` / `IP Address` |
| 3 | `Severity` | ⓘ info icon, funnel + sort | ⊙ small circle icon + `Unspecified` (gray) |
| 4 | `Created By` | funnel + sort | plain email text `#17181C` (e.g. `Christian_Jacobsen+globallab@rapid7.com`, `ECA@rapid7.com`, `tyler_fann+ec@rapid7.com`, `jonathan_schipp+ecatest@rapid7.com`, `michael_rodgers+ec@rapid7.com`) |
| 5 | `Creation Date` | funnel + sort | `Apr 4, 2025`, `Jan 29, 2025`, `Jan 28, 2025`, `Jul 30, 2024`, … |

- Header row: ~44px, text ~14px semibold `#3C4048`, bg white, bottom hairline.
- Body rows: ~48px, bottom hairline `#EDEFF2`; row hover bg `#FAFBFC`.
- **No Rows-Per-Page selector on Seeds** (all 26 shown).
- Footer: centered text `1 to 26 of 26 entries.` (~13px gray). No pagination arrows.

---

## 3) External Attack Surface → IPs & Domains tab (r7_3)

Same tab bar (`IPs & Domains` active). Three stacked blocks:

### 3.1 Discovery notice banner

White card, radius ~10px, padding 20px 24px, `✕` dismiss top-right:

- Line 1: 🖥 monitor icon + `39328 external discoveries have been found` (~17px semibold).
- Line 2 (~14px regular): `Review the external discoveries found in your environment. Accept an external discovery to include it in your attack surface, and reject any external discoveries that you want to omit.`
- Line 3 (~14px regular): `Only approved discoveries are added to your attack plan with the Rapid7 Penetration Testing Service team.`
- Right-aligned button pair: `Show Me How` (**primary solid blue** `#2B4BF2`, white text, radius ~4px,
  padding 8px 16px) + `Review Discoveries` (secondary white, hairline, dark text, same size).

### 3.2 Stat strip

Single white card, radius ~10px, **6 evenly distributed columns**, each: number ~28px **indigo
`#3B4CC0`** + label ~14px `#3C4048` beneath:

`39289 / Not Reviewed` · `0 / Critical Severity` · `0 / High Severity` · `20955 / Domains` ·
`18373 / IP Addresses` · `7671 / Discovered within 30 days`

### 3.3 Discoveries table card

- Header row: left `39328 External Discoveries` (~18px semibold). Right cluster (L→R):
  `Rows Per Page:` label (~14px gray) + **number spinner** (value `50`, up/down steppers, ~72px wide,
  hairline, radius ~6px) · search pill `Search...` (~200px) · `⟳ Refresh` · `Export ⌄`.
- **Columns (verbatim):** checkbox · `Name` (funnel+sort) · `Type` (funnel+sort) · `Severity` (ⓘ+funnel+sort) ·
  `Status` (ⓘ+funnel+sort) · `First Discovered` (funnel+sort) · `Last Discovered` (funnel+sort) ·
  (a further column is clipped at the right edge — starts with `C`, likely `Created`).
- Cells: Names are indigo links — mix of IPv4 (`218.104.191.57`, `60.30.204.104`, `15.197.130.221`,
  `13.248.148.254`, `76.223.26.96`), IPv6 (`240e:6b2:5b0:1:1::71`, `2605:7c00:1:2:65:110:3:156`),
  domains (`www.dgzq.com.cn`, `wiki.epb.wiki`, `acceso.thevanders.ca`). Type: `IP Address` / `Domain`.
  Severity: ⊙ `Unspecified`. **Status badge**: pill `Not Reviewed` — bg light blue-gray `#DCE3F0`,
  text `#1F2A44`, ~12px medium, radius ~4px, padding 2px 10px. Dates `Apr 6, 2025` / `May 19, 2025` style.
- No visible footer in frame (scrolls); assume `x to y of N entries.` pattern as on Seeds.

---

## 4) External Attack Surface → Network Services & Certificates tab (r7_4)

Same tab bar (3rd tab active).

### 4.1 Stat strip (no banner here)

Same 6-column white card, indigo numbers:

`265 / Critical Severity` · `143 / High Severity` · `1174 / Certificates` · `202 / Expired Certificates` ·
`4616 / Services` · `194 / Discovered within 30 days`

### 4.2 Active-filter chip row

Left-aligned under the strip: chip `⏷ Type: Service ✕` (funnel glyph + value + dismiss ✕; bg
`#E8EBF0`, radius ~14px, ~13px) followed by link-style button `Clear all` (bg `#DCE3F0`, blue-dark
text, radius ~14px, ~13px).

### 4.3 Associated Discoveries table

- Header: left `4617 Associated Discoveries`; right cluster: search pill `Search...` · `⟳ Refresh` ·
  `Export ⌄`. **No Rows Per Page here.** **No checkbox column** on this table.
- **Columns (verbatim):** `Name` (sort ↓ only) · `Type` (funnel+sort) · `Severity` (ⓘ+funnel+sort) ·
  `First Discovered` (funnel+sort) · `Last Discovered` (funnel+sort).
- Name cells are indigo links in **`<ip>-<proto>-<port>`** format:
  `192.157.56.139-tcp-8444`, `69.162.95.4-tcp-443`, `69.162.95.4-tcp-80`, `69.162.95.4-tcp-8080`,
  `2607:f8b0:4004:c06::79-tcp-80`, `16.170.127.113-tcp-443`, `69.162.95.4-tcp-1022`,
  `69.162.95.4-tcp-8444`, `69.162.95.4-udp-53`, `104.22.1.184-tcp-2096`, `69.162.95.3-udp-53`,
  `172.253.63.121-tcp-80`. Type: `Service`. Severity: ⊙ `Unspecified`.

---

## 5) Import Feeds page (r7_5, r7_6 — identical frames; Shell B)

Page title: `Import Feeds` (~28px semibold).

**Filter row** (below title, gap ~16px): text input with magnifier-left and ✕-right, prefilled
value `Command`, ~420px wide, radius ~8px, hairline border, white bg · button `Last run ⌄` ·
button `Tags ⌄` (both: light gray bg `#EEF0F3`, hairline, radius ~8px, ~14px, padding 8px 18px).

Feed list = full-width rows separated by hairlines (no card wrapper, no zebra):

### Section `Active` (heading ~20px semibold, rows below)

Row grid (L→R): icon · name+subtitle · schedule+status+edit · action button.

- Icon: orange circle (~36px) with white Rapid7 "7" mark.
- `Rapid7 Command Platform Data` (~16px semibold) / `Rapid7 Command Platform Profile` (~13px gray).
- Right cluster: `Daily, 8:00` (~14px) then pill `⊘ Running` — **green pill**: bg `#DCEFE4`,
  check-circle icon `#1E7F4F`, text `#1E7F4F`, radius ~14px, ~13px — then small ✏️ pencil icon
  (edit). Sub-line under schedule: `Started 19 May 2025, 8:38` (~12px gray).
- Far right: button `⊗ Stop` — **dark solid** bg `#21252C`, white text, radius ~6px, stop-circle icon.

### Section `Never run` (heading ~20px semibold)

7+ rows, identical structure:

- Icon: orange rounded-square (~36px, bg `#F04E23`) with white stacked-database glyph.
- Names (semibold) + subtitle `Surface Command Sandpit Profile` (gray) for every row:
  `Sandpit Demo BigCloud Data` · `Sandpit Demo Cobalt Data` · `Sandpit Demo Config Data` ·
  `Sandpit Demo Core Data` · `Sandpit Demo DeltaGolf Data` · `Sandpit Demo DeltaGolf Next Data` ·
  `Sandpit Demo Romeo Data`
- Status: pill `Not scheduled` (bg `#E8EBF0`, dark text, radius ~14px, ~13px) + ✏️ pencil; sub-line `Never run` (~12px gray).
- Far right: button `⊙ Run now` (white bg, hairline, play-circle icon, radius ~6px, ~14px).

Row height ~72px; vertical rhythm generous.

---

## 6) IP Addresses query page + IP slide-over panel (r7_7–r7_10; Shell B)

### 6.1 IP Addresses list page (r7_7)

Page title: `IP Addresses` (~28px). One large table card:

- **Card header**: left = hamburger "filter views" icon (☰) + `All IP Addresses` (~18px semibold);
  right = `Today 9:58` (~13px gray) + ⟳ refresh icon.
- Second row: pill button `+ Filter` (white, hairline, radius ~14px, ~13px).
- **Columns (verbatim):** `IP Address` · `IP Version` · `Network` · `Public?` · `Cloud Provider` ·
  `Cloud Account` · `Testing Status` · (clipped col) · `⋮` row-kebab column (far right, with a
  `⇥` panel-toggle icon in header).
- Sample rows: `10.0.0.1 / V4 / monke / True / — / — / Not Reviewed` · `100.24.136.2 / V4 /
  100.24.0.0/13 / True / AWS / None / Unknown` · `10.244.2.196 / V4 / aks-vnet-81411487 / True /
  Not Reviewed` · `103.11.153.107 / V4 / 103.11.152.0 - 103.11.155.254 (WEBWERKS1-AP2) / True / Unknown` ·
  `103.224.182.10 / V4 / 103.224.182.0 - 103.224.183.255 (TRELLIAN-AU) / True / Not Reviewed`.
- **Testing Status badges**: `Not Reviewed` = amber-tinted pill (bg `#F9EDCB`, text `#7A5A00`);
  `Unknown` = gray pill (bg `#E8EBF0`, text `#3C4048`). Radius ~4px, ~13px.
- Values `True`, `AWS`, `None` plain text; empty cells blank.
- **Footer**: left `1 – 25 of 4,528` + ⓘ help circle; right pagination pill group: page-number
  bubbles + `1 of 313 pages` + `‹ › ›|` nav (visible in r7_12 variant).
- Row click opens the slide-over below; row-kebab opens the workflow menu (§6.4).

### 6.2 Slide-over panel — frame (r7_8)

- Backdrop: table page dims under a translucent scrim (~`rgba(23,24,28,.35)`).
- Panel: right-anchored, **~38% viewport width**, white, full height, soft shadow
  `4px 0 24px rgba(16,24,40,.12)`, no visible radius on right edge.
- **Header**: `Sales-Demo Jumpbox External` (~20px semibold) with top-right `✕` close.
- **Search field**: full-width rounded input, magnifier-left, placeholder `Search`.
- **Tab bar** (2 tabs, underline style like §2):
  - `◎ General` — active (dark text + 2px dark underline).
  - `ᴵ DNS and Whois (RDA…)` — inactive; leading tiny orange circle badge with "IP"; label truncated with ellipsis.
  - (Right edge shows more connector tabs clipped: `⧉ Rapid7 Command Platform …` + avatar circle.)

### 6.3 General tab content (r7_8)

- `+ Tag` pill button (bg `#EEF0F3`, radius ~14px, ~13px).
- **Field list** — each field = label row (~13px gray `#6B7280` + ⓘ info icon) then value row
  (~15px `#17181C` preceded by a small copy/layer glyph `⧉`); vertical gap ~18px:
  - `IP Address` → `100.24.136.2`
  - `Description` → `AMAZON-AES, US`
  - `IP Version` → `V4`
  - `Network` → `100.24.0.0/13` (underlined link)
  - `Public?` → `True`
  - `Cloud Provider` → `AWS` (underlined link)
  - `Cloud Account` → `None` + italic gray annotation `(reference currently not resolved)`
- Collapsible sections (▶ caret + bold ~15px label): `Additional properties`, `System properties`.
- Bottom section header: `Correlation information` (~16px semibold).

### 6.4 Panel actions menu (r7_10)

Opened from panel `⋯` / row kebab. White dropdown card, radius ~8px, shadow `0 4px 16px rgba(16,24,40,.16)`,
min-width ~300px, items ~15px, padding 10px 16px, hover bg `#F5F6F7`:

1. `View graph` (separated top item)
2. Section label (uppercase ~11px gray): `IPADDRESS WORKFLOWS`
3. `‣ [EXAMPLE] Create ServiceNow Incident`
4. `Send Email`
5. `Send User Request`
6. `Tag Object`
7. `Tag Object` *(appears twice in source — keep)*
8. `Write to Google Sheet`
9. `Create a Service Ticket`
10. `Manage Orphan / Shadow IT`

Each workflow row has two right-side icons: dotted-circle play `◌` and a workflow-jump glyph `⎘`.

### 6.5 DNS and Whois (RDA…) tab (r7_9)

Same field-list pattern, fields:

- `IP Address` → `100.24.136.2`
- `IP Version` → `V4`
- `Global?` → `True`
- `CIDR` → `NET-100-24-0-0-1 (AMAZON-IAD)` (underlined link)
- `ASN` → `AS14618 (AMAZON-AES)` (underlined link)
- `Registry` → `arin`
- `Country` → `United States` (underlined link)
- `Info` → `AMAZON-AES, US`

Then a **nested key/value table** (2-col, hairline grid, header col ~40%):

| Property | Value |
|---|---|
| `CIDR Range` | `CIDR Range (optional)` · `⧉ 100.24.0.0/13` (link) |
| `Cloud Provider` | `Cloud Provider (optional)` · `⧉ CloudProvider: AWS (reference currently not resolved)` |
| `IP Version` | (clipped, `V4`) |

---

## 7) User Dashboard home — Recent Searches / Quick Actions / Help Center **[RECONSTRUCTED]**

*No screenshot in the r7 set; spec from project brief + Command Platform conventions. Verify later.*

- Shell A. Greeting-scale page title (e.g. `Home`).
- Content column with a **search hero bar** (full-width rounded search input, placeholder-style prompt).
- **Three stacked/side-by-side widget cards** (white, radius 10px, hairline, header row = ~18px
  semibold title + optional "View all" secondary button on the right):
  1. `Recent Searches` — list rows: clock/magnifier icon + query text (~14px) + relative time
     (~12px gray); empty state centered gray text.
  2. `Quick Actions` — 2–4 column grid of action tiles: icon-in-peach-square (36px) + label
     (~14px semibold) + one-line description (~12px gray), same tile anatomy as Priority Actions (§1.2).
  3. `Help Center` — rows/cards linking docs & videos: article icon + title + `›` chevron.
- Right rail may carry the gradient assist pill like other pages.

---

## 8) EASM Dashboards — "External Attack Surface Insights" (r7_13, r7_14, r7_15; Shell B)

Sidebar `Dashboards` active. Page header: `External Attack Surface Insights` (~26px semibold) +
`⌄` dropdown (dashboard switcher). Two intro lines (~14px gray):

> `This dashboard is driven from data in the surface command external attack surface management tool.`
>
> `To analyze your organizations footprint - go to Command Platform, Attack Surface, External Assets and add some seeds of your public domains, ASNs and any public IP ranges.`

Hairline separator, then **four tile groups**, each = group heading (~20px semibold) + widget grid.
Widget cards: white, radius ~10px, hairline, title ~16px semibold top-left.

### Group 1 — `EASM Summary`

Layout: 2×2 gray KPI tiles (left, each ~220×190px) + wide trend chart (right, ~2/3 width, same 2-row height).

- **Gray KPI tiles**: bg light blue-gray `#E3E7EA`, radius ~8px, padding 20px; label ~15px
  `#3C4048` top-left; value centered ~44px bold `#17181C`:
  `Total External IPs → 3,879` · `Total Network Services → 7,802` · `Total Certs → 495` ·
  `Total Domains & Subdomains → 9,754` (label wraps to 2 lines).
- **`Network Services Trend`** line chart: white card; y-axis labels `2k 4k 6k 8k 10k`; x-axis
  dates `Apr 20, Apr 22, Apr 24 … May 18` (2-day steps); single flat series at ≈7.8k — thin
  periwinkle line `#5A67D8` with filled dot markers every point; light horizontal gridlines.

### Group 2 — `EASM Vulnerability Insights`

Layout: table card (left ~36%) · blue KPI column (~18%: two stacked tiles) · trend chart (~28%) ·
blue KPI (~18%).

- **`Services with Critical CVEs`** table card, 3 columns: `Name (r)` · `Id (v)` · `Maximum CVSS Score`
  (headers ~13px gray centered; cells ~13px centered, hairline row separators):
  rows → `216.223.125.17-80 / CVE-2012-2400 / 10` · `107.115.5.68 / CVE-2012-2399 / 10` ·
  `216.223.125.17-80 / CVE-2012-2399 / 10` · `216.223.125.17-443 / CVE-2012-2400 / 10` ·
  `208.239.76.43-80 / CVE-2012-2376 / 10` · `54.243.193.135-443 / CVE-2015-0235 / 10` ·
  `208.239.76.40-80 / CVE-2012-2376 / 10` · `158.59.127.249 / CVE-2012-2376 / 10` ·
  `216.223.125.17-443 / CVE-2012-2399 / 10`.
- **Blue KPI tiles** (bg `#2F6DB5`, white label ~15px top-left, white value ~44px bold centered,
  radius ~8px, padding 20px):
  - `Total CVEs on Network Services → 6,391` (top tile) and beneath it `Services with CISA KEV → 130`
    (this lower tile slightly lighter blue `#3D7CC4`).
  - Right column: `Non 80 or 443 Vulnerabilities → 793`.
- **`CVES on Services Trend`** chart: y `2k 4k 6k 8k`; x `Mar 31, Apr 14, Apr 28, May 12`; flat
  gray-blue line ≈6.4k.

### Group 3 — `EASM Application Insights`

Three equal chart cards in a row: `Nginx Versions` (y to 80), `Apache Versions` (y to 50),
`IIS Versions` (y to 350) — vertical bar charts, indigo bars `#5A67D8`.
Above/beside them (r7_15 top) a **server-type table card** + **pie chart**:

- Table (2 cols, right-aligned counts): `Microsoft IIS httpd 303` · `CloudFlare 254` ·
  `CloudFront httpd 221` · `AkamaiGHost 206` · `AWS ELB 201` · `nginx 97` · `Apache httpd 80` ·
  `Exim smtpd 58` · `OpenResty 48`.
- Legend row (chips with colored dots): `Amazon · Azure · BrightoCloud · Linode · GCP …`;
  pie dominated by one periwinkle slice labeled `85.8 %`, minor slices `5.4 %`, `3.8 %` (orange/teal/red/blue).

### Group 4 — `EASM Risky Service Insights`

Layout: red KPI + dark KPI (left column) · big pie chart (center-left) · red KPI + dark KPI
(center-right column) · trend chart (right).

- **Salmon/red KPI tiles** (bg `#E0796F`, white label ~15px, white value ~44px bold):
  `Total Risky Services → 2,794` · `Risky Database Services → 378`.
- **Dark KPI tiles** (bg `#1C1F24`, white label, **red-orange value `#F2544B` ~44px bold**):
  `Total non-SSH Risky Services → 2,434` · `RDP Services → 1,027`.
- **`Risky Services by Port`** pie card: toolbar top-right (4 ghost icons: expand-select,
  snapshot/export, refresh, fullscreen). Pie slices with % labels `36.8 % 16.5 % 12.9 % 11.9 %
  4.8 % 4.7 % 4.1 % 4.0 %`; palette periwinkle/orange/teal/red/sky/green/gray. Legend (dot + port,
  two rows): `3389 · 21 · 22 · 23 · 3306 · 5432 · 445 · 139 · 1433 · 111 · 161`. Card footer:
  `System execution` / `Updated at 09:08 am` (~12px gray).
- **`Risky Services Trend`** chart: y `500 … 3000`; x `Apr 21 … May …`; flat dotted periwinkle line ≈2,800.

---

## 9) Vector Command dashboard — KPIs + coverage chart **[RECONSTRUCTED]**

*The r7 frames only show the `Vector Command` tab label (screens 2–4) and sidebar entry (§Shell B).
Spec from project brief + Rapid7 Vector Command public materials (continuous red teaming:
"vetted attack paths", "prioritized exposures", "same-day findings"). Verify against new captures.*

- Reached via External Attack Surface → `Vector Command` tab, or Shell B sidebar
  `External Attack Surface › Vector Command`.
- Expected anatomy, consistent with §8 conventions:
  - Page header `Vector Command` + program/status subtitle.
  - **KPI strip** (same 6-col indigo-number card as §3.2/§4.1): assets under continuous validation,
    exposures validated, attack paths found, critical findings, same-day findings, coverage %.
  - **Coverage chart**: line/area chart of scope coverage over time using the §8 chart styling
    (periwinkle `#5A67D8` series, 2k-step y labels, date x labels).
  - Findings list re-using the §4.3 table card (Name/Severity/Status badges, Refresh/Export controls).
- Red-team status vocabulary ties to §3.3 Status pills and the docs statuses:
  `Approved · Rejected · Not Reviewed · Not Approved · SaaS` (+ `Unknown`, read-only).

## 10) Vector Command target detail **[RECONSTRUCTED]**

*No screenshot. Directional spec, consistent with the slide-over (§6) and table (§6.1) patterns:*

- Single validated target (host/service) view: header = target name + testing-status badge,
  `⋯` actions menu (View graph + workflows, §6.4).
- Left column: property field-list exactly like §6.3 (label + ⓘ, value + copy glyph).
- Right/below: tabs (underline style) for `Findings`, `Attack paths`, `History`; findings rows use
  severity ⊙ pattern (`Critical/High` colored pills), attack-path rows link into §11 chain view.

---

## 11) Pentest (Vector Command) campaign detail — 5 tabs **[RECONSTRUCTED]**

*No screenshot in the r7 set. Tab names are fixed by the project brief; layout follows the
platform's tab + card conventions (§2 tab bar, §8 cards, §4.3 tables):*

- Header band: campaign name + date range + status pill; right: `Export ⌄` + `⟳ Refresh`.
- **Tab bar (verbatim, in order):** `Report Summary` · `Campaign Details` · `Attack Flow` ·
  `Attack Chain` · `Attack Path Table` — active tab = dark text + 2px blue underline.
- `Report Summary`: KPI tile row (gray/blue tiles per §8) + findings-by-severity donut +
  top-findings table.
- `Campaign Details`: field-list (objective, scope, rules of engagement, team, timeline) in the
  §6.3 label/value anatomy.
- `Attack Flow`: left-to-right stage diagram of the engagement (recon → initial access →
  escalation → exfil) — nodes styled like §12 circular nodes.
- `Attack Chain`: chain visualization — sequenced §12-style typed nodes connected by directed
  edges, per-chain cards.
- `Attack Path Table`: full table card (checkbox col, `Name`/`Severity ⓘ`/`Status ⓘ`/
  `First Discovered`/`Last Discovered` header anatomy with funnel+sort icons, indigo links,
  status pills, `Rows Per Page:` spinner + search + Refresh + Export ⌄, `1 – 25 of N` footer).

---

## 12) Relationship graph (r7_11; Shell B)

Full-bleed white canvas (subtle dot texture), reached via `View graph` (§6.4).

- **Top-left controls**: two pill buttons — `Types` and `Hidden nodes` (white bg, hairline,
  radius ~16px, ~14px, padding 8px 18px).
- **Nodes** (~44px circles, label centered below ~13px gray, truncated with `…`):
  - **Network node**: solid orange `#F04E23` circle, white share/graph glyph, small `*` badge
    top-right (hidden neighbors) — label `100.24.0.0/13`.
  - **AS-set node**: same orange circle + white glyph + `*` — label `AS14618 (AMAZON…`.
  - **IP node (selected)**: pale-pink ring circle `#FBE3DD` containing a smaller solid dark circle
    with serif monospace `IP` glyph; bold dark label `Sales-Demo Jump…`.
  - **Device node**: white circle with orange laptop glyph + `*` badge — label `Sales-Demo Jump…`.
- **Edges**: 1px light gray `#C9CDD4` straight lines connecting nodes to the IP hub.
- Faint radial gray halo behind the cluster center.
- **Bottom-left vertical toolbar** (white rounded card, radius ~10px, shadow, stacked 36px buttons
  with hairline separators): `+` zoom in · `−` zoom out · `⛶` fit-to-screen · `🧹` re-layout/clear.

---

## Design tokens

### Color

| Token | Value (approx from screenshots) | Usage |
|---|---|---|
| `--r7-orange` | `#F04E23` | Brand accent: active nav bar, ratio bar, icons, node fills, feed glyphs |
| `--r7-orange-peach-bg` | `#FBE9E1` | Active sidebar item bg |
| `--r7-orange-dark` | `#8C3A1B` | Ratio bar "cloud" segment |
| `--r7-ink` | `#17181C` | Primary text, big numbers |
| `--r7-slate-800` | `#21252C` | Dark buttons (Stop), dark KPI tiles |
| `--r7-slate-badge` | `#3D4451` | `EXPOSURE COMMAND ADVANCED` badge, tooltip pills |
| `--r7-gray-600` | `#6B7280` | Secondary text, inactive tabs, field labels |
| `--r7-gray-700` | `#3C4048` | Body/description text, table headers |
| `--r7-hairline` | `#E4E6EB` | Card borders, row separators |
| `--r7-hairline-soft` | `#EDEFF2` | Table row lines |
| `--r7-canvas` | `#F7F8F9` | Page background |
| `--r7-link` | `#3B4CC0` | Asset links, stat-strip numbers (indigo) |
| `--r7-primary-blue` | `#2B4BF2` | Primary button (`Show Me How`), active tab underline |
| `--r7-chip-blue-bg` / `-text` | `#DCE3F0` / `#1F2A44` | `Not Reviewed` (EASM) pill, `Clear all` |
| `--r7-chip-gray-bg` | `#E8EBF0` | `Unknown`, `Not scheduled`, filter chip |
| `--r7-chip-amber-bg` / `-text` | `#F9EDCB` / `#7A5A00` | `Not Reviewed` (Testing Status) |
| `--r7-pill-green-bg` / `-text` | `#DCEFE4` / `#1E7F4F` | `Running` feed status |
| `--r7-kpi-gray` | `#E3E7EA` | EASM Summary tiles |
| `--r7-kpi-blue` | `#2F6DB5` (variant `#3D7CC4`) | Vulnerability KPI tiles |
| `--r7-kpi-red` | `#E0796F` | Risky-service KPI tiles |
| `--r7-kpi-dark` | `#1C1F24` | dark KPI tiles; value `#F2544B` |
| `--r7-chart-series` | `#5A67D8` | Line/pie/bar primary series |
| chart palette | `#5A67D8 #F28E4E #4FB3A9 #E05252 #57A6E8 #7BC96F #B8BCC4` | Pie slices |

### Typography

- Rapid7 brand font **Sharp Sans** (geometric sans). Stack:
  `"Sharp Sans", "Inter", -apple-system, "Segoe UI", Roboto, sans-serif`. Google-fonts fallback: **Inter**.
- Scale observed: page title 28/600 · section heading 20/600 · card title 18/600 · big stat numbers
  26–30/700 · KPI tile numbers 44/700 · table header 14/600 (`#3C4048`) · body/table cell 14/400 ·
  labels/aux 12–13/400 gray · badge/uppercase micro 11/600 with 0.05–0.08em tracking.
- Numbers use tabular figures (`font-variant-numeric: tabular-nums`); thousands separators always.

### Radii / shadows / spacing

- Cards: radius 10px; border 1px hairline; shadow `0 1px 2px rgba(16,24,40,.05)` (cards sit nearly flat).
- Buttons: primary/secondary radius 4–6px; pill controls (search, chips, + Filter, Run-now variants) radius ≈ height/2.
- Dropdowns/slide-over: shadow `0 4px 16px rgba(16,24,40,.16)` / `4px 0 24px rgba(16,24,40,.12)`.
- Spacing rhythm: page padding 24–32px; card padding 20–24px; grid gaps 24px (3/4-col bands), 16px (filters);
  table rows 48px, table headers 44px; feed list rows 72px; sidebar width 250px (Shell A) / 230px (Shell B).
- Badges/pills: font 12–13px/500, padding 2–3px 10px, radius 4px (status) or full (chips).
- Tables: white header on white with bottom hairline; sort arrow `↓` and funnel `⏷` ghost icons at ~16px, gray, hover-darker.
- Slide-over: 38vw right panel, scrim `rgba(23,24,28,.35)`, header → search → underline tabs → field list.
- Tabs: 16px labels, 40px column gap, 2px underline (`#2B4BF2` on Shell A tabs, `#17181C` on slide-over), full-width 1px `#E4E6EB` baseline.

### Interaction conventions (implement everywhere)

- Every table card: search pill (`Search...`), `⟳ Refresh`, `Export ⌄`; optional `Rows Per Page:`
  number spinner (seen only on External Discoveries, default 50).
- Column headers carry funnel-filter and sort icons; `Severity`/`Status` carry ⓘ info icons.
- Asset names are always indigo links; clicking a row opens the §6 slide-over.
- Status is always a small pill; keep the two distinct `Not Reviewed` styles (blue-gray on EASM
  discoveries, amber on Testing Status).
- Active nav = peach bg + 3px orange left border; active section parent label turns orange.
