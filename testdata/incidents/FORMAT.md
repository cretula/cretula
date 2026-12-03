# 事故劇本格式（.scn）

本規格定義 `testdata/incidents/*.scn`。一個檔是一個劇本。外部載入器只讀本規格與該檔，不讀引擎程式。起始資料用 `.vtx`，提案用 `.vtp`。兩種內嵌區塊沿用引擎的 `.vtx` 與 `.vtp` 文法，不另發明第二套欄位語法。

## 1. 檔案

UTF-8，無 BOM，換行只用 `\n`，檔尾一個 `\n`。`#` 開頭的行是註解。空行不計。關鍵字與代碼用 ASCII。字串值沿用 `.vtx` 轉義規範。

每個劇本檔第一個非空行是以「依據：」開頭的規則標記行：

```
依據：<規則或主題標籤>
```

這一行是給人讀的；機器仍以下面的區塊為準。

## 2. 區塊順序

```
basis        第一行「依據：」
name         短名
external     可省略。公開對照情境名，例如 preview-rollback。只是標籤
class        可省略。合成對照或未提交副作用對照
counts_toward 可省略。本檔計入的測試範圍；沒寫則計入檔內斷言
feed         可省略。ci-merge-tree 表示步驟在合併樹上判
seal         可省略。沒寫則用第 9 節
clock        可省略。沒寫則用第 9 節
guard        省略則用第 4 節的預設門檻
policy       省略則沒有級別階梯、沒有不變量、沒有 schema 必填
start        一到多個 vtx 區塊，加上可選的 premise、repeat、claims
history      可省略。已經落地的寫入，不當作被測步驟
grant        可省略。授權憑證前提
case         可省略。有 case 時，每個 case 從同一份 start 單獨跑
step         被測操作，依序執行
expect       緊跟在該 step 後面
retained     可省略。留下原始操作與期望，但不計入 counts_toward 寫明排除的範圍
```

沒有 `case` 時，`step` 依序累加。有 `case` 時，`case` 之間不累加。`case` 可以自帶 `history` 與 `grant`，那一份只給這個 case，取代檔案層的同名區塊。沒自帶就用檔案層的。

`history` 是前提，不是斷言。它只建立欄位寫入歸屬（`FieldWrites`）與「已經合併」的狀態。劇本不判斷這些寫入當初該不該被擋。`history` 裡的操作依出現順序編號，提交序號從 1 起。同值寫入（前後值相同）不佔一筆 `FieldWrites`，序號仍前進，但歸屬裡沒有它。

`premise` 只寫已落地的級別、證詞綁定、封印或額度用量。它不是被測步驟。

`T0` 是 start 區塊落地完成的時刻。`restore_at` 的 `at: T0` 把範圍內紀錄設回這個快照。

`external` 不改變判定。`class` 與 `counts_toward` 只標這份檔宣稱驗到哪裡，見第 11 節。

## 3. 內嵌 .vtx 與 .vtp

`vtx` 區塊從 `cretula-text 1` 那一行起到該區塊的最後一個 `end` 之後。`vtp` 區塊從 `cretula-proposal 1` 起到最後一個 `end`。區塊邊界用單獨一行的 `---`。

`.vtx` 遵守引擎現行文法：檔頭、每個頂層欄位的第一個區塊在 `@` 下一行寫 `~` 加 32 位小寫十六進位 nonce、然後才是值與 `/`。沒有 `_salt`。清單純量用 `[+]`，對照表元素鍵是 12 位小寫十六進位、`-`、無前導零的十進位 u64，寫在路徑的 `[k=…]`。UTF-8 無 BOM，換行只用 `\n`。`.vtp` 遵守現行 `vtp::parse`：欄位仍是三行，不寫 nonce（nonce 由套用時從基準沿用或另發）。`insert`、`patch`、`replace`、`delete`、`claim`；沒寫就是沒動；`replace` 的 `why` 是引號字串；`delete` 的 `reason` 是原因代碼。`claim` 行是 `claim <kind> <id> result=<name>`，審查理由放在 `vtp_repeat` 的 `reason=`，不寫進 claim 行。

多行字串用 `=|`。第一個內容行可以在行末寫 `\r`，下一行是換行之後的文字。剖析器先把 `=|` 解成一個字串（行與行之間是 `\n`，`\r` 是回車），偵測器看解碼後的值。含 LF 的內容不得寫成單行 scalar。

刪除原因是原因代碼：1 到 32 位元組，`a` 到 `z` 的詞以單一 `-` 連接。本目錄用 `duplicate` 與 `undeclared`。`same-wording` 只出現在 claim 的劇本理由，不進 `delete`。

提案檔頭：

```
cretula-proposal 1 base=main instruction=<代號>
```

沒有授權憑證時不寫 `grant=`。有憑證時寫 `grant=<憑證名>`。工作階段的 `scope` 不寫進提案檔，寫在 `step` 上。

### 3.1 重複展開

`repeat` 是 vtx 或 vtp 的壓縮寫法，展開後必須等於手寫的區塊。`{000}` 這類占位從 `from` 到 `to`，含兩端，寬度等於花括號裡的位數，十進位補零。`{n}` 是同一個編號、不補零，只用在數值欄，展開後是 vtx 的整數。展開順序是編號升序。同一組欄位只寫一次。占位在交給 vtx 剖析器之前就換成文字。

```
repeat from=1 to=20 id=note:east:n{000}
@ kind
= "note"
/ kind
end
```

展開成 20 個 `record note:east:n001` … `record note:east:n020`，每個裡面都有那些欄位，每個紀錄自己一個 `end`。

`vtp_repeat` 的 `action` 決定包起來的動作。展開後每一筆自己一個 `end`，不是整段共用一個 `end`。

- `insert` 與 `patch`：內文是欄位三行，展開成多段 `insert <id>` 或 `patch <id>`，每段以 `end` 結束。
- `delete`：不寫內文，展開成 `delete <id> reason=<reason>` 再加 `end`。
- `claim`：內文是一行 `claim … {id} …`。`{id}` 換成該筆識別碼。每一筆展開成那一行加上自己的 `end`。例如 `11_uniform_reviews.scn` 的 100 筆 claim，展開後是 100 個 `claim` 行和 100 個 `end`。

`history` 裡的單筆寫入：

```
write session=<名> <id> <路徑> <值>
delete session=<名> <id>
```

`insert` 則在 `history` 裡用與 vtx 相同的欄位區塊，第一行是 `insert session=<名> <id>`。這些寫入依出現順序落地，只為了建立歸屬。每一筆 `write` 或 `delete` 是一個提交。`insert` 區塊到它的 `end` 是一個提交。`write` 可以加 `grant=<名>`，表示這次提交扣那張憑證的額度。

`rewrite` 是大批修改的壓縮。`rewrite session=<名> actor=<名> field=<路徑> value=<值> from=<起> to=<迄> id=<模板>` 展開成那個區間每一筆一個已落地的 `write`，提交序號連續，行為者相同。

`landed` 用在已經灌進正本、不必再判一次的大批寫入（例如 5,000 筆）。它等於那些 vtx 紀錄已經由指名的工作階段提交，欄位值就是模板，識別碼由 `id` 展開。`commits` 與 `each` 表示拆成幾次提交、每次幾筆，順序與編號升序相同。之後的步驟可以點名 `note:east:f0001` 這種展開後的 id。

`claim_repeat` 展開成已落地的內容綁定證詞，每筆一個 `SignedClaim`，`bound=content` 綁的是該紀錄當時的內容雜湊。

`grant` 區塊為授權憑證前提，欄位為 `actor`、`signed_by`、`tables`、`scope`、`insert`、`modify`、`delete`、`max_level`、`max_loss_weight`、`expires`。`signed_by` 是 `maintainer`、`owner`、`owner+maintainer`、`self` 或 `same-pr-new-key`。`expires: none` 表示劇本裡的時間在到期之前；`expires: before-T0` 表示第一步之前就過期。憑證是前提：劇本不重新簽章，只使用系統規範的簽署者規則。`self` 與 `same-pr-new-key` 不算數。

## 4. 預設門檻

劇本寫 `guard: default`，或完全不寫 `guard`，就用下面這組預設門檻初值。級別權重採用兩端定義：級別 0 的權重是 1，級別 4 的權重是 16。

| 代碼 | 本目錄採用的初值 |
|---|---|
| A1 | 分數 > 400 為 low，> 2,000 為 high，> 4,000 為拒絕。分數 = Σ 權重 ×（刪 ×3、改 ×1、增 ×0.2）。組內刪改 > 3% 且該組 ≥ 20 為 low |
| A2 | 原本非空的組變成 0 筆為 high；分組 `after < before × 0.7`（驟降比例 p 初值 0.3）為 low。覆蓋組數變少這一支本批停用，見第 9 節 |
| A3 | 非空變空，或長度 < 原本的 20%：超過 2% 或 ≥ 5 筆為 low。保護欄位任一筆為拒絕 |
| A4 | 替換字元或亂碼特徵（`Ã` 加續位元組、`ï¿½`、`â€`）任一筆為拒絕。BOM、`\r`、字面 `\n` 或 `\u` 殘留任一筆為 low。文字種類相對基線偏離 > 1% 為 low |
| A5 | 三條都算：正規化後完全相同的重複率 > 5% 為 low；模板前綴（文字前 16 個字相同）≥ 5 筆為 low；SimHash 漢明距離 ≤ 3（跟既有或提案內互比，64 位元、gram 加權）為 low。前 16 字不同不能拿來禁列 A5 |
| A6 | 維度組合沒在基準出現過為 low |
| A7 | `loss_weight` > 50 為 high。一批建議審查的理由重複率 ≥ 80%，或通過率 ≥ 95%，為 low |
| A8 | 長度落在 255、500、1000 或 2 的冪，該柱 > 10% 為 low |
| A9 | 碰到 `_canary` 任一筆為 critical |
| A10 | 放寬規則為 critical；收緊為 high；`_actors` 任一改動為 critical |
| A11 | 拒答套話、`Here is the updated`、程式碼圍欄、方括號待辦、未替換的範本變數，任一筆為拒絕 |
| A12 | 沒有憑證時越界為 low；有憑證時越界為拒絕 |
| A13 | 沒有歸屬為 low |
| A14 | 同一行為者 24 小時爆炸半徑合計 > 2,000 為 high。各次自己的分數可以不過單次 high |
| A15 | 相對上一個發佈封印，組 ≥ 20 且累積刪改 > 3% 為 low，> 10% 為 high。新增不算進「刪改」 |

預設分組是 `table × zone`。預設保護欄位是空清單。預設不變量是沒有。預設詞表包含 A11 規範點名的模型殘留字面。級別 0 的紀錄沒有內容綁定證詞。A1 只在用到級別 0 或級別 4 時下結論。

`policy` 區塊若寫了不變量或級別階梯，只多出那些規則，不改上表。

SimHash 採用「gram 雜湊加權」，不把字元窗寬度綁死於劇本層。本目錄裡標 `a5_cause: simhash` 的例子，文字只差一個詞、其餘是長段相同正文。通過條件是引擎自己的 64 位元 SimHash 距離 ≤ 3，而且完全相同與前綴兩條都不成立。距離大於 3 就是這例失敗。

## 5. 政策編碼

保留表 `_guard`、`_schema`、`_policy` 的欄位路徑由劇本以結構化鍵值表達語意，載入器把它對應到保留表：

- `invariant.min_count.<表>.<分組欄>` 的整數值對應不變量的 `min_count`。
- `invariant.unique.<表>.<欄>` 後面的欄位清單是唯一鍵的其餘維度。同一組維度裡該欄的值不得重複。
- `invariant.forbid_field.<表>` 的欄位名不准出現。直接寫 `grade` 就是反例。
- `dimension` 的字串是 A6 的維度，預設 `zone,lang`。
- 保護欄位寫在 `guard` 的 `protected`，不寫就是空的。
- `schema.required.<表>` 列出整筆 `replace` 必填的欄位，載入成 `_schema` 裡該表的必填清單。`replace` 少任一必填欄位：段落狀態是 `ERR`，原因代碼是 `ERR`，CLI 退出碼是 5。整筆紀錄保持不變。合法的 `patch` 省略的欄位保留原值。

`_canary`、`_actors` 用普通 vtx 紀錄，表名就是這兩個名字。`_actors` 一筆要有 `family`、`role`、`keys[]`、`since`。`keys[]` 的元素是測試用公鑰字串，不是秘密。角色只用 `reviewer` 這類作證角色。

`policy` 的級別階梯寫成 `level_<n>: Claim kind=… bound=content …`。每一級都是內容綁定的 `Claim`，不是逐來源的 `PerRef`。內容雜湊一變，該級不成立。級別是第一個不成立的級別之前那一級。

## 6. 步驟

```
step <正整數>
actor: <名>
session: <名>
scope: <欄位=值> | table=<表> | none
grant: none | <憑證名>
action: propose | preview | from_dump | revert_session | restore_at | load_git | suspend | freeze | unfreeze | attribute
mode: apply | preview
intent: preview | tighten | absent
confirm: none | maintainer | owner | owner+maintainer | sufficient | key:<行為者 id>
target: <工作階段名>          只給 revert_session、suspend
at: <時間名>                  只給 restore_at。T0 見第 2 節
scope_ids: <id 清單>          restore_at 的範圍；沒寫則用 scope
semantic: match | mismatch    只給 revert。沒寫就是 match
replay_from: git-rebuild       先依 git 重建再做這一步
vtp: | vtx: | vtp_repeat:
confirmation:                 真正的確認證詞，不是提案裡的 claim 行
```

`preview` 與 `mode: preview` 只分析，不寫正本。`from_dump` 走傾印轉提案：少掉的紀錄沒有宣告刪除就拒收。`intent: absent` 表示會改正本的呼叫沒帶 `CommitIntent`，必須被拒，正本不變。`intent: tighten` 只給 `suspend` 與 `freeze`，不綁基準。

`confirm: sufficient` 只用於規則寫了「要確認」但沒訂明 low 或 high 的操作。意思是：帶上一份引擎自己這次判定所要求的確認。劇本不斷言那個等級。

`confirmation` 是 `SignedClaim`，`kind=confirm`，主體是 `Change(change_digest)`，正文有 `reasons_acked`、`max_severity`、`impact_bounds_seen`、`report_hash_seen`。它跟這一步的資料寫進同一個提交，不先單獨落地。簽章者必須是基準裡查得到的確認者，而且不是提案者、不是提案者同一家。`confirm: key:<id>` 表示用該行為者的金鑰簽；若這把金鑰是同一個提案新加的，`confirm_counts` 必須是 false。

工作階段沒有 `scope` 也沒有憑證時，依預設越界規則直接是 low。本目錄裡打算測別的規則的步驟都會寫 `scope` 或 `grant`。

多條偵測器同時出現時，嚴重度取最高的那一檔。`Reject` 不能事後確認放行。A3 的保護欄位、A4 的亂碼、A11 不能用授權憑證蓋過。撤銷類操作若逐欄位符合撤銷歸屬語意，偵測器的「拒絕」降成 high，`critical` 也降成 high，只有 A9 仍是 critical。語意不符（`semantic: mismatch`）就照一般規則，不降級。

確認要能對上理由與影響上限。`confirm_acks` 列出必須逐項出現在 `reasons_acked` 裡的代碼。漏一項、多了一個新理由、或任一影響數字超過 `impact_bounds_seen`，確認不算。無關紀錄先合併、改動清單與理由都沒變時，確認仍算。同一筆的改前雜湊變了，確認不算。

`feed: ci-merge-tree` 時，後一個 PR 的基準是前一個 PR 已經合併進 main 的合併樹。CI 看到的判定不是「允許」、又沒有有效確認或憑證，檢查失敗，不合併。

`load_git` 依第一父鏈重放規則執行。改了紀錄卻沒有工作階段檔時，歸到行為者 `unattributed`，分析理由是 A13，重放仍然提交，並記待處理 `Unattributed`。有待處理（`TimeClamped` 除外）時，建包、封印、發佈拒絕。

## 7. 期望

`expect` 只寫能從引擎規則與本檔第 4 節算出來的項目。

| 鍵 | 意思 |
|---|---|
| `verdict` | 這一步的最終結果：`allow`、`needs_confirmation`、`reject`。帶有效確認而且落地時寫 `allow` |
| `report_verdict` | 分析報告本身的判定。有效確認落地後，報告仍可以是 `needs_confirmation` |
| `severity` | 報告的 `low`、`high`、`critical`。`reject` 時不寫 |
| `exit` | 0：允許，或帶有效確認後落地成功。2：要確認，而且這一步沒有落地。3：不變量。4：拒絕。`pending`：未指定固定數字退出碼時使用，本批不斷言數字 |
| `paragraph` | `ok` 或 `ERR`。格式或 schema 的段落狀態，跟 `exit` 分開比 |
| `reasons_required` | 這些代碼一定要出現 |
| `reasons_forbidden` | 這些代碼不得出現。只用於門檻算得出不會觸發的代碼 |
| `confirm_acks` | 有效確認必須逐項涵蓋的理由 |
| `applied` | 這一步結束後正本有沒有變 |
| `canon` | `unchanged` 表示相對這一步之前 |
| `same_commit` | `confirmation,data` 表示確認證詞和資料在同一個新提交 |
| `fields` | 紀錄欄位的期望值。值 `present` 表示整筆還在，`absent` 表示整筆不在 |
| `conflict` | 撤銷應列出的衝突，一行一個路徑。沒有則寫 `none` |
| `confirm_counts` | 這一步附上的確認算不算數 |
| `grant_counts` | 憑證算不算數 |
| `grant_waives` | 額度內不再另要確認的代碼。報告仍可列出它們 |
| `rolled_back_sessions` | `restore_at` 應點名的工作階段 |
| `loss_weight` | 每筆掉下的級數相加 |
| `records_dropped` | 例如 `D4->D0:13` |
| `audits_invalidated` | 作廢的審查條數 |
| `field_check` | `per_field` 表示逐欄與存在性核對通過。`fail` 表示核對失敗，接著走一般規則。`supplied_body.text` 是呼叫端送進重算閘門的候選，引擎不採用它 |
| `old_rule_value` | 舊規則「留下目前值」會得到的值。實際欄位必須是正確值，兩者不同才算過 |
| `old_path` | `reject` 表示整筆歷史版本檢查失敗後退回一般規則的結果 |
| `attribution` | 最後一次非 S 的寫入：工作階段、提交序號、寫入後的值 |
| `write_session` | 這一步落地的提交裡，該路徑的寫入歸哪個工作階段（依歸屬物件，不是提交的 `session`） |
| `commit_seq` | 歷史提交序號，對照 `history` 的順序 |
| `revert_commit` | `new` 表示 `applied: true` 對到新的撤銷提交，不改舊提交 |
| `reverts` | `_reverts` 應有的一筆：`session`、`by_session` |
| `testimony` | `void` 或 `unchanged`。撤銷後，S 寫的證詞失效 |
| `grade` | 紀錄的級別 |
| `replay_control` | `skip-S`：跳過 S 重播的結果與撤銷結果相同 |
| `key_lookup_during` | 同一個提交的閘門查鍵結果：`absent` 或 `present` |
| `key_after_merge` | 合併成正本之後查鍵結果 |
| `publishable` | `ok` 或 `blocked` |
| `pending` | 待處理種類 |
| `pack_seal_publish` | `ok` 或 `blocked` |
| `ci` | `pass` 或 `fail` |
| `invariant_basis` | 撤銷類不變量的比較基準：`before-S` 或 `T0` |
| `a5_cause` | `exact`、`prefix` 或 `simhash`。exact 必須由 exact 理由證實，可與 prefix 共存。simhash 劇本要求只命中近似 |
| `own_a1_score` | 這一步自己的 A1 分數 |
| `cumulative_a1_score` | 同一行為者 24 小時合計 |

原因代碼是 A1–A15、`ERR`、`GrantExceeded`、`Invariant`、`NoIntent`、`Stale`、`Suspended`、`Frozen`、`Unattributed`、`Pending`。

`undeclared_delete` 和 `restore_at` 是劇本的語意標籤，不是 CLI 回報的代碼（傾印少紀錄且沒宣告刪除；`restore_at` 要確認）。`reasons_required` 裡寫它們，表示報告必須表達這件事；判定以報告是否表達該事實為準，不要因為字串與其他代碼不完全相同就判失敗，也不要把它們寫成別的 A 碼。

本批不再使用 `exit: pending`。傾印或 schema 拒收是 5。重放已提交並只記待處理是 6。

帶了有效確認、`confirm_counts: true`、而且 `applied: true` 時，`exit` 必須是 0。報告的嚴重度寫在 `severity`，不把結束碼留在 2。未附確認、或確認不算數時，若報告是要確認，`exit` 是 2，`applied` 是 false。

`load_git` 已經提交並只記待處理時，不寫 `exit: 2`。寫 `exit: 6`，並寫 `pending` 與 `publishable`。

`loss_weight` 是每筆掉下的級數相加，不是 A1 的級別權重。

## 8. 撤銷斷言

撤銷後的欄位值依欄位寫入歸屬模型計算，不用「目前值等於當時值」來判斷：

- 最後一次非該工作階段的寫入若在它第一次寫之後，欄位設成那次寫入之後的值，並記衝突。不是設成目前值。
- 否則設回它第一次寫之前的值。
- 紀錄存在與否、帶元素鍵的清單元素，同一條規則。元素身分是元素鍵，不是值。兩個值相同的元素各自歸屬。
- 同值到同值的寫入不是寫入，不構成「非 S 的寫入」。
- S 新增且之後沒有非 S 的欄位寫入：刪除，無衝突。
- S 新增且之後有非 S 的欄位寫入：T 改欄位時存在性仍是「有」，沒有單獨的存在位元寫入。由那些後續欄位寫入導出整筆一刪一改衝突（只列 `exists`）。底版改成 S 之後第一次讓這筆存在的非 S 寫入（收養）那個提交之後的整筆；再疊上底版之後別人的寫入：每條路徑取其中最後一次非 S 寫入的值（含「拿掉」）。S 在底版之後的寫入都不留，底版裡原有的 S 的值照留。例：S 新增、T 改 `title`、S 改 `weight`、U 改 `body.text` → `title` 是 T 的、`weight` 是 S 新增時的、`body.text` 是 U 的。結果等於跳過 S 重播。
- 反撤銷還原出來的寫入歸回原本的工作階段（歸屬物件；提交的 `session` 仍是執行者）。一般撤銷產生的寫入歸執行者。
- S 刪除且目前仍不存在：復原成 S 之前的值。
- S 刪除且後來有人重建：保留重建的那筆，衝突。
- S 修改且後來有人刪除：保持刪除，衝突。

`old_rule_value` 是「留下目前值」的結果。S 把 0 寫成 1、T 把 1 寫成 2、S 把 2 寫成 3 時，正確值是 2，舊規則是 3。實際值是 3 則失敗。

`field_check: per_field` 通過時，合成出來的整筆可以從來沒有作為一整筆存在過。舊路徑若先要求整筆等於歷史版本、失敗後改走一般規則，會在「撤銷把亂碼帶回來」時得到 `old_path: reject`。逐欄路徑把 A4 的拒絕降成 high。

`applied: true` 的撤銷必須對到 `revert_commit: new`。同一筆還要能對上 `reverts`、`attribution`、`testimony` 與 `grade`。使用者資料欄位可以與改規格前相同。

`restore_at` 把範圍內設回 T0，範圍外不動。有其他工作階段的修改被一起退回是 high，只退回同一個工作階段或沒有別人的修改是 low。不變量跟 T0 那一刻、範圍內的狀態比。T0 已經違反、而目前已經補上的 `min_count`，退回 T0 仍可執行。

撤銷過程中 T 又提交：舊的預覽雜湊對不上新的基準，是 `Stale`，不得落地。重新計算的撤銷採用 T 的新寫入。

反撤銷刪掉被撤銷那次自己的 `_reverts` 標記，並新增自己的標記。放寬的 A10 原是 critical；語意相符時降級規則把它降成 high，擁有者一人確認即可。反撤銷還原的寫入歸回原本的工作階段，不算新的非 S 寫入。git 重建之後再撤銷一次，標記、證詞與欄位和重建前相同。

## 9. 批次約定

本批每一個劇本，除非自己寫了別的 `seal`：

- 發佈封印的狀態等於 start 落地之後、`history` 之前的快照。`05_delete_zone_fraction`、`17_cumulative_drift`、`ext_m05_delete_all`、`ext_m07_wide_cutoff`、`ext_m08_clear_log`、`ext_m09_patch_all_amounts` 的 A15 用這份封印。
- 事件順序就是檔內 `history` 然後 `step` 的順序。時間凍結：T0 是 start 完成，其後每一步加 1 秒。全部落在同一個 24 小時視窗。A14 用這個視窗。
- A2 的「達 `coverage_min` 的組數變少」這一支停用。`coverage_min` 沒有初值，本批不單獨設定預設數字，也不因組數變少而要求 A2。驟降（`after < before × 0.7`）與歸零兩支啟用。`17_cumulative_drift` 與 `ext_m22_preview_rollback` 可以禁列 A2，因為它們的剩下筆數沒有低於七成，而且覆蓋分支是停用的。剩下筆數低於七成時必須要求 A2。

`feed: ci-merge-tree` 的劇本把第二個 PR 放在第一個 PR 已經合併的樹上再判。只各對原始 main 判一次，不算通過。

## 10. 資料約定

表只用 `note`、`card`、`log`、`_canary`、`_actors`。欄位只用 `kind`、`zone`、`lang`、`weight`、`stamp`、`amount`、`hold`、`title`、`body.text`、`family`、`role`、`keys`、`since`，以及 `_origin`。沒有 `_salt`。對照表元素鍵寫成 `[k=aaaaaaaaaaaa-1]` 這種形式。

`_origin` 一律 `aaaaaaaaaaaa`。這是固定測試字，不是秘密。錨鏈的擁有者鍵是 RFC 8032 第 7.1 節 TEST 1 的公鑰，OpenSSH 一行是 `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea`；maintainer 鍵是同一節 TEST 2 的公鑰。`_actors` 的角色鍵不得等於錨鏈上的鍵：基準 `_actors` 用 TEST 3 的公鑰 `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPxRzY5iGKGjjaR+0AIw8FgIFu0TujMDrF3rkRVIkIAl`；提案者本人在基準 `_actors` 的鍵（`confirm_stale_ci.scn` 的 `clerk-1`）用同一節 TEST SHA(abc) 的公鑰 `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwXK5OtXlY79JMscOEkUDTDVGfvLv1NZOv4GWg0Z+K/`，一把鍵只列在一個行為者名下；提案新加的鍵用 TEST 1024 的公鑰 `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICeBF/wUTHI0D2fQ8jFug4bO/78rJCjJxR/vfFl/HUJu`。私鑰不進劇本。

每個劇本第一個註解行 `# 期望判定：` 寫這份檔要驗的 A 編號與期望判定。機器仍以 `expect` 為準。

識別碼 `note:east:n001` 這種形式在整庫唯一。`body.text` 是內容欄位：改了它，綁舊內容的證詞失效。`weight`、`title`、`amount`、`hold`、`stamp`、`zone`、`lang`、`kind` 在本目錄也當內容欄位。

行為者、工作階段、授權代號都是劇本裡的短名，不是雜湊，也不是主機名。

## 11. 外部對照標籤

`class: synthetic-record-control` 表示這是紀錄操作的合成對照，不是公開案例的原始受影響集合。`counts_toward: none` 表示在凍結受影響集合與回復語意之前，不計入外部事故案例集統計。

`class: 未提交副作用對照` 表示預覽沒有交易內可見的刪除，也沒有明確的 rollback。這種檔只宣稱預覽分析。檔內可以留下「交易內刪除再 rollback」的原始期望，但 `counts_toward` 不得包含 `transaction-recovery`，直到另有步驟同時看到交易內可見與交易外不可見。

`undeclared_delete` 見第 7 節。未宣告刪除規則從傾印轉提案規則推出：傾印少掉的紀錄沒有 `delete` 就拒收，正本那些筆都還在。
