# cretula

只用 Rust 標準函式庫寫成的儲存引擎。內容包含：內容定址的本機儲存、正規編碼、Prolly 樹與獨立的包含證明、全文與 SimHash 索引、規則分級、受控的寫入流程、Git 歷史重放與重建，以及唯讀的凍結包。校驗碼、雜湊與位元組編解碼都在本 crate 內實作，沒有任何第三方相依套件。

English: [README.md](https://github.com/cretula/cretula/blob/main/README.md).

## 目前狀態

版本 0.1.0，開發中。1.0 之前，位元組格式與公開 API 在版本之間可能變動。請不要用在無法重新產生的資料上。

本 crate 另附一支小工具 `cretula-verify`，離線檢查單一成員檔、證明、切片或重算容器。它不開資料庫、不呼叫 Git、不連網路。驗證整個凍結包（`cretula-verify pack`）目前還不能用。

## 建置

工具鏈固定在 [`rust-toolchain.toml`](https://github.com/cretula/cretula/blob/main/rust-toolchain.toml)。最低支援的 Rust 版本是 1.97（edition 2024），更舊的編譯器沒有測試過。

寫入資料庫需要作業系統的亂數來源，引擎只在 Unix（Linux、macOS、Android）上讀取它。在 Windows 上可以建置，但寫入資料庫會回傳錯誤，持續整合在 Windows 上也只建置測試、不執行。

```
cargo build --release
```

預設 features 是 `frozen`、`build`、`store`、`admin`。

## Features

| Feature | 說明 |
| --- | --- |
| `frozen` | 讀取並驗證凍結包。預設開啟。 |
| `build` | 由傾印檔或快照建立凍結包。依賴 `frozen`，不依賴 `store`。 |
| `store` | 儲存介面、後端，以及寫入儲存的部分。依賴 `frozen` 與 `build`。 |
| `admin` | 閘門的寫入入口。依賴 `store`。只要預覽的建置就不要開。 |
| `agent` | 只預覽的建置：有 `store`、沒有 `admin`。與 `admin`、`raw`、`install`、`fault-injection` 同時開會編譯錯誤。 |
| `raw` | 給測試、測試資料與工具用的低階儲存存取。與 `agent` 同時開會編譯錯誤。 |
| `install` | 安裝凍結包：引擎保管狀態目錄，只接收包與信任位元組。依賴 `build`。與 `agent` 同時開會編譯錯誤。與 `admin` 分開。 |
| `accel` | aarch64 上的硬體 SHA-256，執行時偵測，偵測不到就退回可攜程式碼。預設關閉。預設建置不含 `unsafe` 程式碼。 |
| `fault-injection` | 僅供測試的故障注入。依賴 `raw`。不要在正式建置開啟。 |

## 測試

```
cargo test --release
cargo test --release --features raw
cargo clippy --release --all-targets -- -D warnings
cargo clippy --release --all-targets --features raw -- -D warnings
```

單純的 `cargo test --release` 會略過需要 `raw` 的測試目標；`cargo test --release --features raw` 會跑它們。持續整合另外在 Linux、macOS、Windows 上建置 `--no-default-features --features raw`、`--features raw,install`、`--features raw,accel`、`--features raw,accel,fault-injection`。

部分測試需要搜尋路徑上有 Git。設 `CRETULA_SKIP_GIT_TESTS=1` 可以略過。

`agent_check/` 是獨立的 crate，它的文件測試從外部檢查每種 feature 組合能碰到、碰不到什麼：

```
cd agent_check
cargo test --release --doc
```

`tests/ref_py/` 是獨立的 Python 參考實作，重算 Rust 測試對照的黃金向量（Python 3，只用標準函式庫）。在該目錄執行：`python3 run_all.py`。

## 安全

密碼學程式是自行實作，尚未經第三方安全稽核。

回報安全問題請看 [SECURITY.md](https://github.com/cretula/cretula/blob/main/SECURITY.md)。

## 授權

cretula 採雙授權：

- **開源**：[GNU Affero 通用公共授權第 3 版（僅此版）](https://github.com/cretula/cretula/blob/main/LICENSE)（AGPL-3.0-only）。
- **商業**：著作權人（h4lo-void）另外提供的授權。如果你把 cretula 編進閉源的應用程式或設備再交給客戶或組織以外的任何人，或把它用在閉源的後端服務、讓組織以外的人透過網路使用，就需要商業授權。

評估 cretula，以及只在單一組織內部使用（副本沒有離開組織，也沒有組織以外的人透過網路使用），AGPL 本來就允許，不需要商業授權。要取得商業授權，請寫信到 <licensing@gleesying.com>。細節與常見情境對照表請看 [LICENSING.md](https://github.com/cretula/cretula/blob/main/LICENSING.md)（英文）。

本專案的官方位置是 <https://github.com/cretula/cretula> 與 <https://crates.io/crates/cretula>。

## 貢獻

目前 cretula 只接受問題回報與討論，不接受程式碼 pull request。請看 [CONTRIBUTING.md](https://github.com/cretula/cretula/blob/main/CONTRIBUTING.md)。
