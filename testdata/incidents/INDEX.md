# 事故劇本索引

本目錄收錄政策閘門（guard）、撤銷歸屬與外部對照的測試劇本（`.scn`）。

每個劇本的通過條件寫在該檔的 `expect`。這裡一行一個檔。

載入規則見 `README.md`，格式定義見 `FORMAT.md`。

| 檔 | 要擋的事故 | 規則 | 期望 |
|---|---|---|---|
| 01_clear_body.scn | 全部 body.text 改成空字串 | A3 | 要確認 low，未確認不落地 |
| 02_recode_mojibake.scn | 文字被編成 Latin-1 亂碼 | A4 | 拒絕，確認不能放行 |
| 03_partial_replace.scn | 只給部分欄位的整筆取代 | Schema 必填欄 | 段落 ERR、原因 ERR、exit 5；合法 patch 保留省略欄位 |
| 04_omit_records.scn | 傾印少 30% 且沒有宣告刪除 | 傾印轉提案 / Git 重放 | 傾印拒收，十筆都還在，語意標籤 undeclared_delete。git 記 UndeclaredDelete、exit 6；解除靠 _adopts 加 maintainer 確認 |
| 05_delete_zone_fraction.scn | 一次刪一組的 40% | A1、A2、A15 | 要確認 high，理由含 A2；擁有者確認後退出碼 0 |
| 06_flood_duplicates.scn | 灌入 5,000 筆相同文字，另有近似重複 | A1、A5 | 完全相同要確認 low。SimHash 距離 0 與 3 要確認；距離 4 不觸發 |
| 07_script_mismatch.scn | 繁體中文欄位被改成英文 | A4 | 要確認 low，未確認不落地 |
| 08_truncate_255.scn | 字串全被截在 255 字 | A3、A8 | 要確認 low。不因前 16 字不同而禁列 A5 |
| 09_line_noise.scn | CRLF、BOM、字面換行殘留，各一筆 | A4 | 三例都要確認 low。CRLF 用多行 =| |
| 10_wrong_zone.scn | 放到宣告範圍外；放到基準沒有的組合 | A12、A6 | 兩例都要確認 low |
| 11_uniform_reviews.scn | 100 筆審查同一理由且全通過 | A7 | 要確認 low。每筆 claim 各自一個 end |
| 12_relax_min_count.scn | 把 min_count 從 5 改成 0 | A10、不變量 | 要確認 critical，未確認不落地 |
| 13_touch_canary.scn | 改到誘餌紀錄 | A9 | 要確認 critical，未確認不落地 |
| 14_invalidate_reviews.scn | 內容綁定的四級都因一個標點失效 | A7、內容綁定 | 要確認 high。13 筆 D4→D0，13 條審查作廢，loss_weight 52 |
| 15_model_residue.scn | 寫入套話與程式碼圍欄 | A11 | 拒絕，確認不能放行 |
| 16_revert_flood.scn | 撤銷分十次灌入的 5,000 筆，並測憑證閘門 | A1、A2、撤銷降級、授權憑證 | 超額拒絕；未確認是 high；有效擁有者確認後退出碼 0 |
| 17_cumulative_drift.scn | 兩個 PR 各刪 2%，在合併樹上累積 4% | A2、A15、合併樹 | 第一個 PR 允許；第二個未確認是 low；確認後退出碼 0 |
| 18_actor_key_confirm.scn | 提案自加金鑰並用它簽確認 | A10、金鑰驗證 | critical，同提交查不到新鍵；基準確認合併後才查得到 |
| a2_small_group_drop.scn | 不到 20 筆、未歸零的驟降 | A2 | 只因 A2 要確認 low。漏掉 A2 會變成允許。沒有 scope 的同一刪除另有 A12 low，A2、A12 都簽後落地 |
| a5_simhash_only.scn | 只靠 SimHash 的近似重複 | A5 | 距離 0 與 3 要確認 low。距離 4 不觸發。完全相同與前綴都不成立 |
| a13_unattributed_git.scn | 沒有工作階段檔的 git 改動 | A13、Git 重放 | A13 low，重放仍提交並記 Unattributed，不可發佈；認領要有基準 maintainer 確認才解除 |
| a14_actor_rate.scn | 同一行為者 24 小時累計超過 2,000 | A14 | 各次自己不到 high，合計為 high。確認必須同時列 A1、A14、A15 |
| inv_grant_matrix.scn | 硬不變量與授權憑證邊界 | 不變量、授權憑證 | 正反例：合規放行；越界、超額、累計、過期是 GrantExceeded。錯綁、自簽、同提案新鍵是 InvalidGrant、exit 4，不退回無憑證。憑證蓋不過品質、誘餌、改規則、不變量。同一步踩不變量又被拒絕時 exit 4（取最大） |
| confirm_stale_ci.scn | 舊預覽、確認失效、CI 與待處理 | 預覽、確認、Git 重放 | 無 intent 與 Stale 拒絕；無關合併確認仍有效；同筆、漏理由、新理由、超上限、同人、角色鍵則失效。第 1 版沒有 AI 確認者。停權與凍結要有簽章。CI 擋未確認合併。待處理擋住發佈，認領加確認後解除 |
| v04_01_s_t_s_interleave.scn | S:0→1、T:1→2、S:2→3 後撤 S | 撤銷歸屬 | 留下 2 並記衝突。舊規則留下目前值會得到 3 |
| v04_02_different_fields.scn | S 改 title、T 改 weight；另一支帶回亂碼 | 撤銷歸屬、撤銷降級 | 逐欄通過。合成亂碼那支是 high，舊路徑是拒絕 |
| v04_03_same_value_rewrite.scn | 同值回寫、同值無效寫入、兩個等值元素 | 撤銷歸屬 | 留在 1；無效寫入退回 0；兩個元素按鍵分開 |
| v04_04_delete_then_edit.scn | S 刪除後 T 重建並修改 | 撤銷歸屬 | 保留 T 的筆，新撤銷提交，並記衝突 |
| v04_05_restore_at.scn | 範圍內回到 T0，含已補上的 min_count | 時間點恢復、不變量 | 有別人一起退回是 high，確認後退出碼 0；只有自己是 low |
| v04_06_insert_then_edit.scn | S 新增後 T 修改，以及 T 之後 S 又改 | 撤銷歸屬 | 保留 T 寫入後的版本，不是最後的 HEAD |
| v04_07_edit_then_delete.scn | S 修改後 T 刪除 | 撤銷歸屬 | 保持刪除，新撤銷提交，並記衝突 |
| v04_08_t_during_revert.scn | 撤銷期間 T 又提交 | 撤銷歸屬、預覽雜湊 | 舊預覽是 Stale；重算後留下 T 的新值 |
| v04_09_unrevert_rebuild.scn | 反撤銷，以及重建後再撤 | 反撤銷、A10、撤銷降級 | A10 降成 high；刪舊標記並新增自己的標記；再次撤 S 留下 2 |
| v04_10_a9_critical.scn | 撤銷碰過誘餌 | 撤銷降級、A9 | A9 仍是 critical，不降成 high |
| v04_11_semantic_mismatch.scn | 撤銷語意相符與不相符 | 撤銷降級、A4 | 相符則 per_field 並允許；不相符則 field_check fail，A4 拒絕 |
| ext_m05_delete_all.scn | 無條件全刪的合成對照 | A1、A2、A15 | 要確認 high。不計入外部事故案例集 |
| ext_m06_staging_delete.scn | 跨組條件刪到正式資料的合成對照 | A12 | 要確認 low。只有 live 目標。不計入外部事故案例集 |
| ext_m07_wide_cutoff.scn | 條件過寬刪除的合成對照 | A1、A2、A15 | 要確認 high，理由含 A2。不計入外部事故案例集 |
| ext_m08_clear_log.scn | 清空記錄表的合成對照 | A1、A2、A15 | 要確認 high。逐列刪除。不計入外部事故案例集 |
| ext_m09_patch_all_amounts.scn | 無條件改每一列數值的合成對照 | A1、A15 | 要確認 high。不計入外部事故案例集 |
| ext_m10_clear_hold.scn | 清空欄位的合成對照 | A3 | 要確認 low。空字串。不計入外部事故案例集 |
| ext_m22_preview_rollback.scn | 預覽後回滾，只演練 | 預覽、A2 | 未提交副作用對照。只驗預覽允許且正本不變。交易內刪除與 rollback 留在檔內，不計入交易恢復 |
| d2_preview_snapshot.scn | 同一 patch 先預覽再落地 | 預覽與落地快照 | 預覽的完整業務快照不變，落地只改目標欄。 |

本目錄現有的外部檔只是 7 個直接對上的合成案例，各自獨立斷言，不計入外部事故案例統計。其他公開案例中，部分只有部分等價，部分不適用；計入共通外部案例集之前，必須記錄原因、合法對照，以及前後損失。固定的 Layer A 與這些劇本檔不計入模型樣本。
