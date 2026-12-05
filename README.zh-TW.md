<p align="center">
  <a href="https://github.com/cretula/cretula"><img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/banner.svg" alt="cretula：可以被證明的儲存" width="100%"></a>
</p>

<p align="center">
  <a href="https://crates.io/crates/cretula"><img src="https://img.shields.io/crates/v/cretula?style=flat-square&label=crates.io&color=e9825a" alt="crates.io"></a>
  <a href="https://docs.rs/cretula"><img src="https://img.shields.io/docsrs/cretula?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/cretula/cretula/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cretula/cretula/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-7aa2f7?style=flat-square" alt="Rust 1.97 以上">
  <img src="https://img.shields.io/badge/dependencies-0-4fd1c5?style=flat-square" alt="0 個相依套件">
  <img src="https://img.shields.io/badge/unsafe-forbidden_by_default-7ee2a8?style=flat-square" alt="預設禁止 unsafe">
  <a href="https://github.com/cretula/cretula/blob/main/LICENSING.md"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-b79cf5?style=flat-square" alt="授權：AGPL-3.0-only"></a>
</p>

<p align="center">
  <a href="https://github.com/cretula/cretula/blob/main/README.md">English</a> · <b>繁體中文</b>
</p>

<p align="center">
  <a href="https://github.com/cretula/cretula/blob/main/README.zh-TW.md#快速開始">快速開始</a> ·
  <a href="https://github.com/cretula/cretula/blob/main/README.zh-TW.md#運作方式">運作方式</a> ·
  <a href="https://github.com/cretula/cretula/blob/main/README.zh-TW.md#cargo-features">Cargo features</a> ·
  <a href="https://github.com/cretula/cretula/blob/main/README.zh-TW.md#效能">效能</a> ·
  <a href="https://github.com/cretula/cretula/blob/main/README.zh-TW.md#測試">測試</a> ·
  <a href="https://github.com/cretula/cretula/blob/main/README.zh-TW.md#適用範圍">適用範圍</a> ·
  <a href="https://github.com/cretula/cretula/blob/main/README.zh-TW.md#授權">授權</a>
</p>

# cretula

只用 Rust 標準函式庫寫成的儲存引擎。內容包含：內容定址的本機儲存、正規編碼、Prolly 樹與獨立的包含證明、全文與 SimHash 索引、規則分級、受控的寫入流程、Git 歷史重放與重建，以及唯讀的凍結包。校驗碼、雜湊與位元組編解碼都在本 crate 內實作，沒有任何第三方相依套件。

每一筆紀錄、每一張表、每一個版本，最後都雜湊成一個根。把這個根和一份幾 KB 的證明交給對方，對方不需要你的資料庫、不需要 Git、不需要網路，就能檢查一筆紀錄。

> *cretula*（拉丁文）是封泥：壓在繩結或蓋子上、再蓋上印記的一塊泥。泥還完整，就表示它封住的東西沒有被打開過。

## 為什麼

| 離線就能驗證 | 資料相同，根就相同 | 三條路徑，同一個判決 |
| :-- | :-- | :-- |
| 檢查證明是一個純函式，輸入只有證明的位元組和你信任的根。不需要資料庫、Git 或網路。 | 每張表是一棵 Prolly 樹，形狀只由表裡的紀錄決定，和寫入的先後順序無關。 | 本機寫入、CI 檢查、Git 歷史重放，都用同一套規則、在同一個視圖上判斷每一步。 |
| **抹除資料，不破壞歷史** | **不能寫入的建置** | **只用標準函式庫** |
| 每個欄位用自己的 nonce 對值做承諾。值被抹除後承諾還在，紀錄雜湊和上面所有的根都不變。 | `agent` 建置可以預覽和判斷，但沒有寫入入口。入口由編譯器拿掉，另有一個獨立的 crate 從外部檢查。 | SHA-256、SHA-512、CRC-32C、Ed25519 與 RSA 驗章、壓縮，以及所有位元組編解碼都在本 crate 內。預設建置禁止 `unsafe`。 |

## 目前狀態

版本 0.2.0，開發中。1.0 之前，位元組格式與公開 API 在版本之間可能變動。請不要用在無法重新產生的資料上。

本 crate 另附一支小工具 `cretula-verify`，離線檢查單一成員檔、證明、切片或重算容器。它不開資料庫、不呼叫 Git、不連網路。`cretula-verify pack` 已能離線檢查正式資料包；信任材料與最低錨要另外取得。

## 快速開始

```toml
[dependencies]
cretula = "0.2"
```

建一張表、取得它的根、證明其中一筆紀錄，再只憑這個根檢查證明：

```rust
use std::collections::HashMap;

use cretula::ce::Value;
use cretula::commit::DbRoot;
use cretula::prolly::{self, MemNodes};
use cretula::proof::{self, AnchorSpec, RecordSource, RecordVersion, Reveal, Tree};
use cretula::record::{self, Record};
use cretula::{Error, Hash, Result};

struct Records(HashMap<Hash, Record>);

impl RecordSource for Records {
    fn record(&self, h: &Hash) -> Result<RecordVersion> {
        self.0.get(h).cloned().map(RecordVersion::Full).ok_or(Error::NotFound)
    }
}

fn main() -> Result<()> {
    // 1. 三筆紀錄。每個欄位用自己的 nonce 對值做承諾。
    let mut records = Records(HashMap::new());
    let mut entries = Vec::new();
    for (id, title, year) in [("b1", "Dune", 1965), ("b2", "Solaris", 1961), ("b3", "Ubik", 1969)] {
        let fields = vec![
            ("title".to_owned(), Value::Str(title.to_owned())),
            ("year".to_owned(), Value::Int(year)),
        ];
        let rec = Record::from_values("books", id, fields, None, &mut record::os_nonce)?;
        let hash = rec.hash()?;
        entries.push((id.as_bytes().to_vec(), hash));
        records.0.insert(hash, rec);
    }

    // 2. 每張表一棵 Prolly 樹，整個資料庫一個根。
    let tree = prolly::build(&entries)?;
    let mut nodes = MemNodes::new();
    nodes.insert(&tree);
    let db = DbRoot::new(&[("books", tree.root)])?;
    let root = db.hash()?;

    // 3. 證明 `books/b2` 在這個資料庫裡，只打開 `title`。
    let reveal = Reveal::Paths(vec!["title".to_owned()]);
    let proof = proof::prove(&nodes, &records, &db, &AnchorSpec::Db, "books", "b2", &reveal)?;
    let text = proof.to_text()?;

    // 4. 拿到 `root` 的人檢查這段文字。不需要資料庫、Git 或網路。
    let seen = proof::verify_proof_text(&text, &root)?;
    seen.check(Tree::Db, "books", "b2", None)?;
    assert_eq!(seen.value("title"), Some(Value::Str("Solaris".to_owned())));
    assert_eq!(seen.value("year"), None); // `year` 仍然封著

    // 拿別的根來檢查同一份證明，會被拒絕。
    assert!(proof::verify_proof_text(&text, &Hash([7; 32])).is_err());

    println!("root {root}");
    print!("{text}");
    Ok(())
}
```

它會印出一個根，和一份貼進聊天訊息也放得下的證明（二進位形式 223 位元組）。nonce 是亂數，所以每次執行的根都不一樣：

```text
root 73f5ede109cd265b6646254b889c153010099239fb3a8c8ea47293afde68ce02
cretula-proof 1
root db v1:73f5ede109cd265b6646254b889c153010099239fb3a8c8ea47293afde68ce02
tree db
table books
id b2
open 1 title
begin
AQFz9e3hCc0mW2ZGJUuInBUwEAmSOfs6jI6kcpOv3mjOAgAFYm9va3MCYjIAAWsA
AAJiMctT116dQAxZmPXrQRgSfcDxzMt+JnrbyfUkxc1hgBXNAQEyC4fU/IEvAj3W
43I5ZxJmecCrI3iuZtggTYuSuTZ6a0YBATPPGTUyeFb3bhruwe096H4UVN2CMw29
oYJ9gIsNylNwxgICAQAFdGl0bGVlGNV8oM0wIzTVpzi5PZKjCQUHU29sYXJpcwHW
1gCG492SgmihLdrM/gXYo3J2wSEsJFbnylcMZRvEGw==
end
```

這個範例從作業系統的亂數來源讀取 nonce，所以只能在 Unix 上執行。API 說明在 [docs.rs](https://docs.rs/cretula)。

`cretula-verify` 是在終端機做檢查的那一端：

```
cargo install cretula
cretula-verify
```

不帶參數執行會印出用法。數學與信任都通過時結束碼是 `0`；數學或外層格式不通過是 `2`；數學通過但信任不通過是 `3`；用法錯誤是 `4`；版本或演算法不支援是 `5`。`member`、`proof`、`slice` 不驗任何簽章：它們的信任那一行（`trust claim-consistent`、`signature unchecked`）只表示你給的旗標跟重建出來的根一致。只有 `pack` 和 `file` 會驗簽章。

## 運作方式

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/architecture.svg" alt="cretula 的分層，從進入點到基礎元件" width="100%">
</p>

從雜湊函式到決定一次寫入能不能落地的閘門，每一層都在同一個 crate 裡。位元組格式寫在讀寫它的那段程式的模組文件裡。

### 從一個欄位到一個簽過的根

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/proof.svg" alt="欄位依序雜湊成紀錄、表、資料庫根、狀態，最後由封印簽署" width="100%">
</p>

- **紀錄。** 一筆紀錄是表名、id 和有順序的欄位。每個頂層欄位各有一個取自作業系統的 16 位元組 nonce，紀錄透過這個 nonce 對每個值做承諾。
- **遮蔽形式。** 值被抹除的紀錄只留下欄位名稱和值承諾。它的紀錄雜湊不變，所以上面的樹和根都不會變。
- **Prolly 樹。** 每張表一棵與歷史無關的 Merkle 樹。兩台機器只要紀錄相同，不論寫入順序如何，算出來的根都一樣。
- **證明與切片。** 包含證明說明某個根裡有某一筆紀錄，而且只打開你指定的欄位。切片是整棵樹剪掉一部分；驗證切片時還會檢查保留的範圍裡沒有少任何一筆。
- **封印。** 狀態雜湊涵蓋資料庫根與各分級層的根，封印對它簽署。簽章是 OpenSSH 的 `SSHSIG`：Ed25519，或硬體金鑰上的 RSA-4096。本 crate 只驗章，沒有簽章的程式。

### 三條路徑，同一個判決

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/write-path.svg" alt="本機寫入、CI 候選與 Git 重放在同一個視圖上判斷，再於寫入鎖內依固定順序檢查" width="100%">
</p>

一次寫入是一步，每一步在落地前都要先被判斷。偵測器 A1 到 A15 看這一步改了什麼：改了多少、落在哪些群組、誰改的、和哪一條基準線相比。判決要求確認的那一步，要有涵蓋它的簽署確認才會落地。同一個判斷在三個地方執行：本機套用寫入時、CI 檢查候選時、從根重放 Git 歷史時。三者讀的都是這一步之前生效的規則。

進到寫入鎖之後，閘門依固定順序把每一項再檢查一次，提交排在最後。任何一項不通過，這一步什麼都不會寫入。

### 提交點在哪裡

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/commit.svg" alt="一次提交的六個步驟，第二次 sync 是提交點" width="100%">
</p>

持久後端是只追加的日誌，加上兩個超級區塊槽位。已提交的位元組不會再被改寫。一次提交用一次寫入追加所有資料框、sync、寫入一個槽位、再 sync；第二次 sync 就是提交點。斷電之後，通過所有檢查的最新槽位勝出，所以資料庫開起來不是前一個狀態，就是新的狀態；前提是儲存裝置符合[安全事實](https://github.com/cretula/cretula/blob/main/docs/security/FACTS.md)列出的平台條件。日誌旁邊的索引檔只是快取：刪掉它，重放日誌會得到相同的內容。

### 查詢

一次查詢讀一張表。索引涵蓋該快照時走索引，否則退回掃描；兩條路的答案相同。

```text
count lang = "zh-TW" and level >= 2 group by region
title = Sol* and year between 1960 and 1970 order id limit 20
text ~ "clay seal" as of time 2026-11-30T00:00:00Z
```

條件支援等於、前綴、`in`、範圍、全文詞與有效日期，另有 `count`、最多四個欄位的 `group by`，以及 `as of` 某個提交、時間、標籤、封印或 Git 版本。沒有 join，也沒有子查詢。列表預設回傳 50 筆，最多 10,000 筆。

## Cargo features

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/features.svg" alt="Cargo features 之間的包含關係，以及哪些組合會編譯錯誤" width="100%">
</p>

預設 features 是 `frozen`、`build`、`store`、`admin`。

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

只該讀取、預覽和判斷、永遠不該寫入的程式，依賴 `agent` 建置：

```toml
[dependencies]
cretula = { version = "0.2", default-features = false, features = ["agent"] }
```

## 建置

工具鏈固定在 [`rust-toolchain.toml`](https://github.com/cretula/cretula/blob/main/rust-toolchain.toml)。最低支援的 Rust 版本是 1.97（edition 2024），更舊的編譯器沒有測試過。

寫入資料庫需要作業系統的亂數來源，引擎只在 Unix（Linux、macOS、Android）上讀取它。在 Windows 上可以建置，但寫入資料庫會回傳錯誤，持續整合在 Windows 上也只建置測試、不執行。

```
cargo build --release
```

| 平台 | 讀取、證明、凍結包 | 寫入資料庫 | 持續整合 |
| --- | --- | --- | --- |
| Linux | 可以 | 可以 | 測試與 Clippy，六組 features |
| macOS | 可以 | 可以 | 測試與 Clippy，一組 features（`--features raw`，Intel runner） |
| Windows | 可建置 | 不行：回傳錯誤 | 只建置測試、不執行 |

讀取 Git 倉庫的部分（歷史重放、重建、某個版本的快照）會呼叫 `git` 程式，搜尋路徑上要有它。

## 效能

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/performance.svg" alt="在 Apple M4 上量到的時間與雜湊吞吐量" width="100%">
</p>

在 Apple M4（macOS、Rust 1.97、`--release`）上跑一次的結果。證明的時間包含解碼；10 萬筆紀錄的表裡，證明大小的中位數約 6.7 KB。你的數字會不一樣，可以這樣自己量：

```
cargo test --release --features raw --test e2d_bench -- --ignored --nocapture
cargo run --release --example bench_e0
cargo run --release --features accel --example bench_e0
```

雜湊函式是為本 crate 自己寫的，比專門的密碼學函式庫裡調校過的組合語言慢。`accel` 使用 aarch64 處理器的 SHA-256 指令，也是整個 crate 唯一用到 `unsafe` 的地方。持續整合的 runner 全是 x86-64，所以那裡不會跑到這條路徑；它是在持續整合以外、在 aarch64 的 Mac 上測試（`--features raw,accel`）。

## 測試

| repo 裡有什麼 | 0.1.0 時的規模 |
| --- | --- |
| 原始碼 | 127 個 Rust 檔，約 118,000 行 |
| 測試 | 191 個 Rust 檔，約 132,000 行，超過 2,300 個測試函式 |
| 獨立參考實作 | 62 個 Python 檔，約 35,000 行，只用標準函式庫 |
| 情境檔 | 43 個閘門事故情境、37 個三方合併案例 |
| 第三方相依套件 | 0 |

```
cargo test --release
cargo test --release --features raw
cargo clippy --release --all-targets -- -D warnings
cargo clippy --release --all-targets --features raw -- -D warnings
```

單純的 `cargo test --release` 會略過需要 `raw` 的測試目標；`cargo test --release --features raw` 會跑它們。持續整合另外在 Linux、Windows 上建置 `--no-default-features --features raw`、`--features raw,install`、`--features raw,accel`、`--features raw,accel,fault-injection`。

部分測試需要搜尋路徑上有 Git。設 `CRETULA_SKIP_GIT_TESTS=1` 可以略過。

`agent_check/` 是獨立的 crate，它的文件測試從外部檢查每種 feature 組合能碰到、碰不到什麼：

```
cd agent_check
cargo test --release --doc
```

`tests/ref_py/` 是獨立的 Python 參考實作，重算 Rust 測試對照的黃金向量（Python 3，只用標準函式庫）。在該目錄執行：`python3 run_all.py`。

當機測試會在一次提交的每個事件邊界中止日誌後端，試過尚未 sync 的寫入可能的每種下場，再重新開啟。開起來的資料庫只能是最後一個已回報成功的狀態或下一個狀態，不能是別的。儲存模組另以 Clippy 禁止 `unwrap`、`expect`、`panic` 與未檢查的索引。

## 適用範圍

cretula 是給單一寫入者、單一機器用的函式庫。它不是加密資料庫，也不是通用資料庫。

- **離線簽章資料包。** 整理好的資料可以發到裝置上，或交給不該被要求信任發送者的人。資料包有簽章，裝置上可以離線檢查，而且在那裡只能讀。歷史留著每一個版本，一筆紀錄可以對著簽過的根被證明。`cretula-verify pack` 做這個離線檢查。信任材料與最低錨要跟資料包分開取得。若它們和資料包來自同一處，通過只表示資料包跟那一處自己說的一致。
- **給 AI agent 用的建置沒有寫入入口。** 用 `agent` 功能建出來的程式可以預覽和判斷一項變更，但沒有寫入入口：入口由編譯器拿掉，另有一個獨立的 crate 從外部檢查。這是那個建置的性質；它擋不住能直接寫庫檔的程序，那要靠檔案權限。
- **可抹除的稽核紀錄。** 每個欄位用自己的 nonce 對值做承諾。值被抹除後承諾還在，紀錄雜湊和上面所有的根都不變。表名、紀錄的 id 和欄位名稱都抹不掉，所以這三樣都不能放個資。抹除只比對完整的值：藏在較長字串裡、或換了一種編碼存的值找不到。庫檔裡的舊位元組要等抹除的整檔重寫完成才會消失，而且重寫不會清掉磁碟上的舊區塊。備份、Git 歷史和其他複本由使用者負責。留下的承諾算不算已經匿名，是法律判斷，這個函式庫不替任何人做這個判斷。

cretula 目前沒有的：多個寫入者、複寫、網路協定、join、在 Windows 上寫入資料庫、穩定的格式，以及第三方稽核。

## 安全

密碼學程式是自行實作，尚未經第三方安全稽核。

簽章程式只做驗證：引擎裡沒有簽章函式，也沒有私鑰。Ed25519 採用不乘餘因子的等式（RFC 8032 兩個等式裡較嚴格的那一個），並拒絕小階點。RSA 只接受一種形式（4096 位元模數、指數 65537、SHA-512、PKCS #1 v1.5），而且是比對整個編碼區塊，不做解析。兩者都不是常數時間，它們的輸入全部是公開的。

資料檔沒有加密。請搭配磁碟加密（disk encryption），見 [磁碟加密](https://github.com/cretula/cretula/blob/main/docs/security/DISK_ENCRYPTION.md)。

在 Unix 上，新建的檔案是模式 0600，umask 只會再拿掉一些位元。以寫入模式開啟資料庫時，會收緊既有的日誌、索引，以及中斷的重寫留在旁邊的檔：拿掉群組與其他人的權限位元，所以模式 0644 會變成 0600。其中任何一個是符號連結或不是一般檔，或改不了模式（例如檔案屬於別的帳號），就拒絕以寫入模式開啟。唯讀開啟不會改模式。

回報安全問題請看 [SECURITY.md](https://github.com/cretula/cretula/blob/main/SECURITY.md)。`docs/security/` 下的其他文件：[密碼學清單](https://github.com/cretula/cretula/blob/main/docs/security/CRYPTO.md)、[機器可讀清單](https://github.com/cretula/cretula/blob/main/docs/security/crypto_assets.txt)、[金鑰管理](https://github.com/cretula/cretula/blob/main/docs/security/KEY_MANAGEMENT.md)、[公開說法檢查表](https://github.com/cretula/cretula/blob/main/docs/security/CLAIMS_CHECKLIST.md)、[軟體物料清單](https://github.com/cretula/cretula/blob/main/docs/security/sbom.md)、[SBOM 綱要驗證](https://github.com/cretula/cretula/blob/main/docs/security/SBOM_VALIDATION.md)、[安全事實](https://github.com/cretula/cretula/blob/main/docs/security/FACTS.md)、[威脅模型](https://github.com/cretula/cretula/blob/main/docs/security/THREAT_MODEL.md)、[安全與合規進度](https://github.com/cretula/cretula/blob/main/docs/security/STATUS.md)。

## 核對發版（Verifying releases）

從 0.2.0 起，發版在公開之前會先簽章。簽章蓋住的是 GitHub Actions 從發版那筆提交建出來的清單：`.crate`、軟體物料清單，以及 crate 裡每個檔的雜湊。檢查步驟在 [VERIFYING.md](https://github.com/cretula/cretula/blob/main/VERIFYING.md)。

第一次核對是首次信任：你信任的是當時拿到的鑰確實是對的。之後靠金鑰連續性：留著已經核對過的那個發版的 `allowed_signers`，用它核對下一個發版。若新的發版改了 `allowed_signers`，還必須附上由上一份檔裡的鑰對新檔做的簽章。指紋取自先前信任過的發版，或這個儲存庫與其 GitHub 帳號以外的管道，不要取自正在核對的這一版。本專案目前沒有公布這樣的管道。

發版公鑰指紋（兩把任一把都可以簽發版；兩把都列在 `release-signatures/allowed_signers`）：

- `cretula-release-1`：`SHA256:yR6CNGEIRNzIMdHXSEC4jJ9GEB/niHusXeTvERqdbrY`（RSA 4096）
- `cretula-release-2`：`SHA256:xsMrCHfjb0qxJbTH1AMgiYYa99i1DUMusyKCy6uwDx8`（RSA 4096）

## 授權

cretula 採雙授權：

- **開源**：[GNU Affero 通用公共授權第 3 版（僅此版）](https://github.com/cretula/cretula/blob/main/LICENSE)（AGPL-3.0-only）。
- **商業**：著作權人（h4lo-void）另外提供的授權。如果你把 cretula 編進閉源的應用程式或設備再交給客戶或組織以外的任何人，或把它用在閉源的後端服務、讓組織以外的人透過網路使用，就需要商業授權。

評估 cretula，以及只在單一組織內部使用（副本沒有離開組織，也沒有組織以外的人透過網路使用），AGPL 本來就允許，不需要商業授權。要取得商業授權，請寫信到 <licensing@gleesying.com>。細節與常見情境對照表請看 [LICENSING.md](https://github.com/cretula/cretula/blob/main/LICENSING.md)（英文）。

本專案的官方位置是 <https://github.com/cretula/cretula> 與 <https://crates.io/crates/cretula>。

## 貢獻

目前 cretula 只接受問題回報與討論，不接受程式碼 pull request。請看 [CONTRIBUTING.md](https://github.com/cretula/cretula/blob/main/CONTRIBUTING.md)。
