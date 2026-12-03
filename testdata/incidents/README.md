# 事故劇本怎麼載入

`*.scn` 是政策閘門（guard）的測試劇本。欄位文法在 `FORMAT.md`。這份說明載入器要把劇本轉成引擎輸入的規則。劇本裡的 `.vtx` 可以直接交給 `vtx::parse_loose`；展開 `repeat` 之後，`vtx::write` 再 `vtx::parse` 必須成功。`.vtp` 先展開 `vtp_repeat`，再交給 `vtp::parse`。

每個劇本的 `# 期望判定：` 寫對應的 A 編號與期望判定。斷言以該步的 `expect` 為準。

## vtx

- 沒有 `_salt`。每個頂層欄位的第一個區塊，`@` 的下一行是 `~` 加 32 位小寫十六進位 nonce。同一頂層欄位的後續區塊不再寫 nonce。
- 元素鍵是 `12 位小寫十六進位` + `-` + 無前導零的十進位 u64，例如 `aaaaaaaaaaaa-1`。路徑寫 `[k=…]`。純量清單用 `[+]`。
- `repeat`、`landed`、`insert session=` 是展開前的模板。`{000}` 的寬度是括號裡的位數，十進位補零。`{n}` 不補零。展開後每一筆自己一個 `end`。交給剖析器之前就要展開。

## vtp

- 提案欄位不寫 nonce。套用時，改過的頂層欄位發新 nonce，沒改的沿用基準。`emit` 要有該筆的基準版本；載入器從這一步之前的正本拿。
- `delete` 的 `reason` 是原因代碼：1 到 32 位元組，`a`～`z` 的詞用單一 `-` 連接。本目錄用 `duplicate`、`undeclared`。
- `replace` 的 `why` 是引號字串，不是原因代碼。
- `claim <kind> <id> result=<name>` 才是提案行。A7 的理由寫在 `vtp_repeat` 的 `reason=`，展開時不放進 claim 行。

## 原因代碼與系統表

`_sessions.deletes` 的原因、`_adopts.reason`、`_reverts.reason`、`_suspends.reason` 都是原因代碼。

工作階段標頭的欄位順序是：`actor`、`parent`、`kind`、`grant`、`instruction_ref`、`instruction_hash`、`tool`、`proposal_hash`、`scope`、`touched`、`deletes`、`started_ms`。劇本的 `session`、`actor`、`scope` 填進這 12 欄。沒寫的雜湊欄位用該步提案正文的 SHA-256，不準用全零。

沒有工作階段檔的 git 改動用合成標頭，欄位固定：

- `actor` = `unattributed`
- `instruction_ref` = `git-replay`
- `instruction_hash` = SHA-256(`cretula/v1/unattributed\0`)
- `tool` = `load_git`
- 刪除原因 = `undeclared`

這份標頭的 nonce 由 id 推導，不讀作業系統亂數。git 提交 id 放在提交物件，不放進標頭。

`_adopts` 的欄位順序是 `from`、`kind`（`write` 或 `delete`）、`table`、`id`、`field`、`to`、`by`、`reason`、`supersedes`。`delete` 的 `reason` 是原因代碼且 `field` 為空；`write` 的 `reason` 為空。

待處理種類為九個：`UndeclaredDelete`、`DuplicateId`、`Unattributed`、`AmbiguousAttribution`、`Unparseable`、`TimeClamped`、`NonceMismatch`、`PurgeHeld`、`GuardRejected`。本批劇本用到 `Unattributed` 與 `UndeclaredDelete`。`PurgeHeld` 與 `GuardRejected` 這批沒有步驟，載入器仍要認得這兩個名字。

## 步驟怎麼變成呼叫

- `mode: preview` 只分析，不寫。`mode: apply` 才寫。
- `mode: apply` 或 `mode: preview` 省略 `intent:` 時，載入器帶 `CommitIntent::Preview`，綁這一步的基準。只有寫明 `intent: absent` 才不帶 `CommitIntent`，期望 `NoIntent`。
- `intent: preview` 與省略相同，只是寫明。`intent: tighten` 只給 `suspend` 與 `freeze`，不綁基準。
- `confirm: none`、`confirm: maintainer`、`confirm: owner`、`confirm: sufficient` 都不是確認本身。要算數的確認必須有 `confirmation` 區塊。載入器不替它補任何欄位。
- 省略 `impact_bounds_seen`、`report_hash_seen` 或 `change_digest_seen` 時，載入器不自動補。沒列出的組或項目上限是 0。應通過的確認必須自己寫上每一個可能大於 0 的計數。明確寫 0 表示該計數必須是 0。
- `report_hash_seen: this-step` 與 `change_digest_seen: this-step` 綁這一步分析報告自己的值，在確認附上之前就算好。`pre-merge` 綁同一份提案在這案例的 `history` 寫入與 `prior_merge_touches` 發生之前的那兩個值。`report_hash_seen` 只留證據，不拿來比相等。`change_digest_seen` 必須等於重算的改動摘要，不相等則確認不算。
- `impact_bounds_seen` 是上限：實際數 ≤ 寫下的數。鍵的形狀是 `表.分組.removed`、`表.分組.changed`、`表.分組.inserted`。一筆紀錄只進這三個計數的其中一個：刪除只計 `removed`，新建只計 `inserted`，還在而且有欄位改動只計 `changed`。系統表用同一組三個計數，分組鍵是 `_`。本步的報告列與確認列不計。`loss_weight`、`records_dropped`、`audits_invalidated`、`export_delta` 另計，是 0 就省略，不寫進 `impact_bounds_seen`。
- 資料步驟的確認只列資料表。該步看得見的寫入是系統表時才列那個表：停權列 `_suspends`，凍結列 `_guard`，認領列 `_adopts`，撤銷列 `_reverts`，加鍵列 `_actors`。同一提交自己的那一筆工作階段標頭不算進任何影響計數：每個提交恰有一筆，計它只多一個固定的 1；標頭仍在 `change_digest` 的改動清單裡被綁住。別的工作階段標頭（例如撤銷時被標記的對象）照常計數。
- `preview_root: bind <名字>` 把該步預覽的預測根存下來。後一步的 `expected_base: step-1.preview_root` 讀這個值。`report_hash: bind <名字>` 同樣存這一步的報告雜湊。v04_08 用這兩個。
- `supplied_body.text` 是呼叫端交進重算閘門的候選正文。引擎重算。對得上寫 `field_check: per_field`，對不上寫 `field_check: fail`，然後走一般規則。v04_11 用這個。
- 檔案開頭到第一個 `case` 之前是一個隱含案例。每個具名 `case` 都從同一份 start 重跑。`case` 裡的 `premise` 與 `history` 只給該案例。
- `action: declare` 已停用。它不解除 `UndeclaredDelete`。解除靠 `_adopts`（`kind: delete`、`reason` 是原因代碼、`field` 空）加上對那些認領內容 id 的有效確認。
- `action: attribute` 寫 `_adopts`。`AdoptPolicy`：結構檢查之後，認領要有基準 maintainer 對該認領內容 id 的有效確認；被認領的改動自己重判是 high 或以上時改由擁有者簽。把該改動放到 `to` 那個工作階段重判，結果若是拒絕，認領不成立。`confirm: none` 不夠。A13 是 low，maintainer 即可。
- `confirmation` 裡的 `subject: adopt` 加 `adopt_ids: [...]` 是簡寫：載入器展開成每個認領內容 id 各一張獨立的確認證詞（`Claim`，主體綁該筆認領的內容 id），其餘欄位（簽者、`reasons_acked`、`max_severity`、`impact_bounds_seen`、`report_hash_seen`、`change_digest_seen`、`expires_ms`）照抄；每張各自驗，任一張不成立，對應那筆認領就不成立。

## 歷史、重放與沒有提案時的雜湊

`history` 裡的每一行都在該步開始前寫進這案例的基準。

- `write session=<S> <table>:<id> <field> <value>`：該工作階段已落地的一筆欄位寫入。
- `landed session=<S> grant=<G> commits=<N> each=<M> from=<A> to=<B> id=<模板>`：基準裡已有 N 個合併過的提交，每個提交在該憑證下新增 M 筆。憑證必須已經在基準的 `_grants`。
- `suspend session=<actor> target=<session>`：基準裡已有一筆生效的停權。
- `freeze session=<actor>`：基準裡已有凍結。
- `claim session=<S> id=<id> kind=<kind> bound=<bound> result=<name>`：該工作階段在該內容上的一張 `_claims` 證詞。`claims` 區塊把多張放在一起。
- `unrelated_merge`：另一個提交先落地的欄位寫入，不碰這次確認所涵蓋的改動摘要，確認仍有效。
- `prior_merge_touches`：另一個提交先落地、而且碰到同一批紀錄的欄位寫入。重算的 `change_digest` 因此和簽下去的 `pre-merge` 不同，確認不算。
- `load_git` 的 `deleted:` 與 `changed:` 是簡寫，不是完整 vtx。載入器做成合成標頭：`actor` = `unattributed`，`instruction_ref` = `git-replay`，`instruction_hash` = SHA-256(`cretula/v1/unattributed\0`)，`tool` = `load_git`，刪除原因 = `undeclared`。git 提交 id 只放提交物件。`proposal_hash` = 這些 `changed` 與 `deleted` 行的 UTF-8、依檔案順序以 `\n` 連接之後的 SHA-256。不是全零，也不是一份真提案。
- `replay_from: git-rebuild`：這一步在從 git 重建出的庫上判，不在記憶體裡的 start 快照上判。v04_09 用這個。
- 沒有 `.vtp` 的步驟（停權、凍結、解凍、只有認領）：`instruction_ref` 用該步寫明的 instruction，沒寫就用動作名（`suspend`、`freeze`、`unfreeze`、`attribute`）。`instruction_hash` = 該 `instruction_ref` 的 UTF-8 的 SHA-256。`proposal_hash` = 該步系統寫入文字的 UTF-8、依檔案順序以 `\n` 連接之後的 SHA-256。停權一行是 `suspend target=<T> by=<session> reason=<code>`。凍結一行是 `freeze reason=<code> epoch=<n>`。認領每筆一行：`adopt <kind> <table> <id> <field> to=<to> by=<by> reason=<code>`。不准全零。

停權簽章 `suspend-sig` 的位元組是 `"cretula/v1/suspend-sig\0"` 接上該筆 `_suspends` 的內容 id。凍結簽章 `freeze-sig` 的位元組是 `"cretula/v1/freeze-sig\0" ‖ CE(List[Str(reason), Bytes(freeze_epoch.to_be_bytes())])`（`freeze_epoch` 為 u64、固定 8 位元組大端）。解除停權是 high。`unfreeze` 是 critical，並把 `freeze_epoch` 加一。

## 政策與前提

`policy:` 在開跑前寫進基準，不製造證詞。

- `schema.required.<表>`：逗號分隔的欄位名，依書寫順序成為 `_schema` 的必填清單。
- `invariant.min_count.<表>.<分組鍵>: N`：該組至少 N 筆。
- `invariant.unique.<表>.<欄位>`：冒號後面的欄位是分組鍵，該欄位在組內不可重複。
- `invariant.forbid_field.<表>`：該欄位不准出現。
- `levels` 加上 `level_N: Claim ...`：第 N 級的成立條件。沒有 `levels` 時用引擎預設的 0 到 4 階，載入器不另造證詞。`inv_grant_matrix.scn` 沒有 `levels`，就是這一條。

`premise:` 只給該案例，不寫進共用基準，也不是 `_claims`。`grade <id>: N` 與 `grade <id>..<id> = N` 只設定該案例拿來和憑證 `max_level` 比的有效級別。

## 確認與憑證

確認的 `reasons_acked` 必須逐項蓋住報告裡每一個有效理由。漏一項就不算。撤銷類在語意相符時，偵測器的拒絕與 critical 降成 high，只有 A9 仍是 critical。不變量改用比較基準，不跟著降。

誰簽：low 是錨鏈上的 maintainer 或擁有者；high 是擁有者；critical 是一把擁有者金鑰加一把不同的 maintainer 金鑰，兩把各簽同一份完整界限。同一把簽兩次、或兩把都是擁有者，不算。`confirm: sufficient` 取該級別的最低組合：low 用 maintainer，high 用 owner，critical 用上面兩把。`signer: baseline-anchor` 不再代表 critical 的雙簽。

擁有者金鑰是 RFC 8032 第 7.1 節 TEST 1 公鑰 `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`。OpenSSH 公開格式：

`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea fixture-public`

maintainer 金鑰是同一節 TEST 2 公鑰 `3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c`。OpenSSH 公開格式：

`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID1AF8PoQ4lakrcKp00bfrycmCzPLsSWjMDNVfEq9GYM fixture-public`

私鑰不在劇本裡。簽章是 sshsig。簽的位元組是確認正文的規範編碼：kind、Change(change_digest)、reasons_acked、max_severity、impact_bounds_seen、report_hash_seen。有寫 `expires_ms` 時，該欄位進內容 id，也進這段簽署訊息。

確認者的金鑰不得是這次改動裡任何工作階段行為者的金鑰。這個 PR 新加的鍵、提案自帶的 `_actors`、舊信任域的簽章，都不算。`_actors` 裡的角色鍵在第 1 版不能確認任何級別。擁有者只來自錨鏈。第 1 版沒有 AI 確認者，`_actors` 不准放 `role: owner`。

`role_gate: reviewer` 表示這把鍵在基準裡查得到，但角色不是確認者，確認不算。`key_lookup_during: absent` 表示同一個提案新加的鍵，在這一步的閘門上看不到。兩件斷言不同。

`expires_ms` 選填。省略表示無期限。載入器看到省略時不准填 30 天。應用層確認指令的提示預設是 30 天，簽之前可以改長或清空；那是指令的提示，不是載入器的預設。判定用把這張確認帶進庫的那個提交的引擎事件時間。重放用該提交的引擎時間，不跟牆上時鐘改判。本批劇本沒有寫 `expires_ms`。

憑證：

- 標頭點名的憑證必須已經單獨合併進基準根的 `_grants`，而且由錨鏈簽過。同一個 PR 裡新出現的憑證不能用。
- 額度內：`grant_counts: true`，被豁免的代碼寫在 `grant_waives`。額度內豁免 A1、A2、A5、A6、A7、A12、A13、A14、A15。不豁免 A3、A4、A8、A11、A9、A10 與不變量。
- 超額、範圍外、過期：拒絕，exit 4，理由 `GrantExceeded`。事後確認不能放行。額度不退。該憑證此後視為已超額。已進 main 的逾額：撤掉該事件還留著的影響，作廢那張憑證，另開新授權憑證。
- 點了名卻找不到、被遮蔽、actor 或範圍或表或授權代號或雜湊對不上、簽章壞、簽署者角色不夠、自簽、或同一個 PR 才出現的鍵：直接拒絕，exit 4，理由 `InvalidGrant`，`grant_counts: false`，`grant_disposition: invalid`，`applied: false`。不退回「沒有憑證」再判，也不是 `GrantExceeded`。引擎若用另一個穩定代碼，載入器把劇本裡的 `InvalidGrant` 對到那個代碼，斷言仍然是拒絕且不套用。

`max_level` 比 `premise` 給的有效級別。`max_loss_weight` 比這一步的 `loss_weight`。硬拒沒有「這一次例外」。誤擋只能改窄規則或欄位設定，改規則是 A10，要簽、要留紀錄。`_guard` 必須能寫一條小範圍規則。本批沒有「寫窄規則解開誤擋」的步驟。

## expect 怎麼對引擎輸出

- `verdict`、`report_verdict`、`severity`、`exit`、`applied`、`canon`：這一步的判定、報告本身的判定、級別、結束碼、有沒有寫進正本、正本有沒有變。
- `reasons_required` 每個都要出現。`reasons_forbidden` 每個都不准出現。`confirm_acks` 是之後那張確認必須逐項簽下的理由，本身不是確認。
- `confirm_counts`：這一步附上的確認是否算數。
- `pending`：待處理種類清單，順序不拘，集合要相同。`publishable` 與 `pack_seal_publish` 是 `ok` 或 `blocked`。除了 `TimeClamped`，待處理擋住 pack、seal、publish。
- `fields`：`present`、`absent`，或欄位值。路徑是 `表:id` 或 `表:id.欄位`。
- `paragraph`：`ok` 或 `ERR`，對段落狀態。
- `field_check`：`per_field` 或 `fail`。
- `loss_weight`、`records_dropped`、`audits_invalidated`、`grade`：影響報告上的同名輸出。`grade` 是每筆有效級別。
- `grant_counts`、`grant_waives`、`grant_disposition`：憑證閘門。`invalid` 就是上一節的直接拒絕。
- `key_lookup`：步驟之後根裡的紀錄是 `present` 或 `absent`。`key_lookup_during`：閘門當下看不看得到該鍵。
- `role_gate`：簽者在基準 `_actors` 或錨鏈上的角色。角色不夠則確認不算。
- `session_actor`：該步工作階段標頭的 `actor`。合成標頭是 `unattributed`。
- `reverts_removed`：這一步拿掉的 `_reverts` 列。`session: S` 表示拿掉指向 S 的那一列。
- `severity_before_cap`：撤銷降級之前的偵測級別。`severity` 是降級之後的級別。
- `testimony`：`unchanged` 或 `void`。`testimony_id` 是那張證詞所綁的紀錄。
- `simhash`：`表:id` 對到該筆整筆文字欄位的 16 位小寫十六進位指紋（見下面「SimHash」），`distance` 是配對的漢明距離。寫成 `表:id.欄位` 時只算那一欄。`a5_cause` 是 `exact`、`prefix` 或 `simhash`，指出 A5 是哪一支成立。
- `same_commit`：這些東西在同一個提交。`ci`：`pass` 或擋住。`revert_commit`、`replay_control`、`old_rule_value`：撤銷提交是新的、重放控制、以及舊規則會留下的值。

`undeclared_delete` 與 `restore_at` 仍是劇本標籤，不是已公開的 CLI 代碼。傾印拒收寫 `undeclared_delete`。git 的待處理寫 `UndeclaredDelete`，兩條不斷言成同一個字串。

## SimHash

SimHash 第 1 版使用統一的文字正規化與特徵、投票、距離規則。A5 的指紋取**整筆紀錄的文字**，本目錄的新增紀錄是 `kind`、`zone`、`lang`、`body.text` 四欄，`weight` 不是文字。本目錄不宣告近似重複欄位。

兩種介面取文字的方式不同，本目錄只鎖第一種：

- **A5（`guard` 的偵測）**：逐欄位往下讀巢狀文字。每個欄位的值裡，所有字串都算，包括對照表與清單裡面任一層的字串（`body.text` 是對照表 `body` 裡的字串），每個字串各自正規化成一欄，不跨欄。
- **Query 欄位萃取（`query::text_columns(紀錄, IndexSpec::dup_fields())`）**：先依 `IndexSpec` 選欄位（有宣告近似重複欄位就用它，沒有就用文字欄），只取欄位本身的字串值與清單裡直接的字串元素，不往對照表裡面讀。同一筆紀錄在兩種介面下的指紋可以不同。稠密純量各算一次，相鄰純量再算一對。三個純量以內的詞算整詞。更長的詞每連續三個純量算一次。分隔符不算。FNV-1a 64 再加 SplitMix64。某一格設與清的票數相同時該位元是 0。漢明距離是 xor 之後的 popcount。至少兩筆命中才算 A5（「命中 ≥ 2 列」）。距離 ≤ 3 觸發。距離 4 不觸發。

`a5_simhash_only.scn` 與 `06_flood_duplicates.scn` 鎖三對（兩個劇本共六對），指紋是 A5 的整筆指紋。試具與 `tests/incidents_parse.rs` 用獨立參考實作（`tests/v06/norm.rs`、`tests/v06/simhash_oracle.rs`，不呼叫引擎的 `text`、`simhash`）以及 `tests/ref_py/text_ref.py` 重算並核對，逐位元相符。左邊都是 `Alpha opening.` 加十二句 `page`：

- 距離 0：右邊是 `Bravo opening.` 加十二句 `page`。左右都是 `98395fc4ddf82869`。A5 low。完全相同與前 16 字兩支都不成立。
- 距離 3：右邊尾端三句改成 `lake`。左 `98395fc4ddf82869`，右 `98397fc4ddd82a69`。A5 low。
- 距離 4：右邊尾端四句改成 `lake`。左 `98395fc4ddf82869`，右 `98397fc4ddda2a69`。`reasons_forbidden` 含 A5，允許，exit 0。

早期版本曾用 `leaf`（尾端四句、五句），距離只在 `body.text` 單欄是 3 與 4；整筆指紋兩對都是 4，所以改用上面兩對。

這三個十六進位與距離是獨立對照的固定值：引擎的判定（A5 是否出 `a5-duplicate-near`）與它們不符時，是要查的差異，不是改常數的理由。

## 補充規則（本批無對應步驟）

1. 硬拒不准「這一次例外」。誤擋改窄規則或欄位設定（A10）。本批沒有寫窄規則的步驟。
2. 憑證逾額而且已經進 main：撤掉還留著的影響，作廢該憑證，額度不退，另開新授權憑證。本批的超額案例斷言拒絕與 `GrantExceeded`，沒有單獨一步演示「作廢後重開」。
3. 憑證要先單獨合併進 main 才能用。同 PR 新鍵的案例斷言 `InvalidGrant`。
4. 抹除改寫尚未完成時，擋住 `load_git` 與 `compact`。讀取照常。本機寫入先過抹除閘。錯誤指向 `purge --resume`。本批沒有這一步。
5. 第 1 版抹一個欄位就遮整個版本。本批沒有這一步。
6. 確認的 `expires_ms` 選填，空白是無期限。見上面「確認與憑證」。本批沒有填這個欄位。

## 未覆蓋項目

這批沒有 `PurgeHeld` 的步驟，也沒有把覆蓋組數變少當成 A2，也沒有抹除改寫與單欄遮蔽的步驟。除 vtx／vtp 剖析、上述三對 SimHash 及載入器整合測試外，未跑引擎完整路徑的情境以測試框架為準。

## 測試覆蓋

- `tests/incidents_loader.rs` 的 LEDGER 只列 runner 所觀察的結果。引擎在記憶體庫使用真 gate，快照掃描比完整業務列。Git/CI 臂另報告候選理由、重放根、案件和發佈結果。
- 兩個 pass-pending 維持原樣：它們要靠上層應用的命令列入口才能跑完整劇本，不在本 repo 內。
- 正式策略啟用及代表資料的整合測試需已簽生效的政策、Git 入口與正式資料。公開劇本和確定性測具只量合成證據。
