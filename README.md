# English

## Usage

Cert_Thief.exe signed.exe payload.exe out.exe
Cert_Thief.exe signed.exe payload.exe out.exe --corrupt --no-checksum



| Option | Description |
|------|------|
| `--corrupt` | Deliberately damages the last byte of the signature block |
| `--no-align` | Appends without 8-byte alignment |
| `--no-checksum` | Does not recalculate the checksum |

## Notes

- Use it only against test targets you own or operate.
- It is not for forging real signatures or applying them to distribution binaries.
- Where possible, run it in an isolated environment (a VM, etc.).

---

# 한국어

## 사용법

Cert_Thief.exe signed.exe payload.exe out.exe
Cert_Thief.exe signed.exe payload.exe out.exe --corrupt --no-checksum



| 옵션 | 설명 |
|------|------|
| `--corrupt` | 서명 블록 끝 1바이트를 일부러 손상 |
| `--no-align` | 8바이트 정렬을 지키지 않고 붙임 |
| `--no-checksum` | 체크섬을 다시 계산하지 않음 |
