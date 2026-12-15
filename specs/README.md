# Kitsune Specs (Wall A → Wall B)

クリーンルーム実装向けの客観的仕様。XNU 著作物・原ソース断片・内部名の丸写しは含まない。
全て `dyld_shared_cache_arm64e` (macOS 27.3 / 26C62 / Mac15,12 / arm64e) の実測に基づく。

## 対象アーティファクト
- Cache UUID: E5C038AD-820A-3CD0-B4AC-962803B1EDB0
- Arch: AARCH64 arm64e (cputype 0x0100000c, cpusubtype 0x80000002)
- Images: 4141 / SubCaches: 81
- Shared region: 0x180000000 .. 0x34C604000 (7GB)

## ファイル
| file | 内容 |
|---|---|
| 00_artifact_metadata.jsonl | キャッシュ来歴・基本パラメータ |
| 10_syscall_abi.jsonl | BSD syscall の ABI（レジスタ・svc・戻り値・エラー判定） |
| 11_errno_convention.jsonl | errno 変換則（-1 返却・Cフラグ） |
| 20_macho_segments.jsonl | 主要イメージの LC_SEGMENT_64 レイアウト |
| 21_image_headers.jsonl | イメージヘッダ（コマンド数・フラグ） |
| SPEC_syscall_abi.md | ABI の文章仕様 |

## 制約（実測に基づく）
- **syscall 番号テーブル・構造体フィールドの意味はカーネル側にあり、このキャッシュには含まれない**。
  よって syscall 番号や struct のオフセットはここでは確定できない（捏造しない）。
- dyld キャッシュから確定できるのは「呼び出し規約」「エラー判定」「イメージ/セグメント配置」まで。
