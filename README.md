# 英克瑞 (Incream) 电梯卡密钥派生算法

逆向工程英克瑞电梯梯控系统 MIFARE Classic 1K 卡的 Sector 5 密钥派生算法。

**逆向方法**：两张物理卡 → 模式匹配 → 推导出全部 6 个字节的线性公式。
**验证结果**：多张新卡实测通过，输出与麦田IC助手一致。

## 密钥算法

```
Key[0] = UID[0] ^ UID[2] ^ 0xFF
Key[1] = (UID[1] + 0x42) & 0xFF
Key[2] = (UID[0] + 0x37) & 0xFF
Key[3] = (0x41 - UID[0]) & 0xFF
Key[4] = UID[1] ^ 0x74
Key[5] = (UID[2] + 0x45) & 0xFF
```

KeyA == KeyB。所有运算为单字节算术。

### 示例

```
UID:  07 0E C2 42
Key:  3A 50 3E 3A 7A 07

UID:  E7 B1 CD 42
Key:  D5 F3 1E 5A C5 12
```

## 数据格式 (Sector 5, Block 0)

```
00 10 12 00 │ 42 XX 63 9C │ 01 YY 03 ZZ │ 00 00 00 00
├──Header──┤ ├UID校验+常量┤ ├──楼层数据──┤ ├──填充──┤
```

- `Header`: 发卡系统编号（`00 10 12 00`）
- `42 XX`: `UID[3]` + `UID[2]`（身份校验）
- `63 9C`: 固定魔数（非日期，非校验和）
- `01 YY 03 ZZ`: `建筑(01)` + `楼层(YY=hex-3)` + `类型(03)` + `上限(ZZ)`

### 楼层编码

`实际楼层 = hex值 - 3`

| hex | 实际楼层 |
|-----|---------|
| 01  | B2      |
| 02  | B1      |
| 04  | 1F      |
| 1E  | 27F     |

### 通层卡格式

```
01 FF 02 FF 03 FF 04 FF
├1栋全层┤├2栋全层┤├3栋全层┤├4栋全层┤
```

同时需将 S5B2 byte 7 设 `03`（通层标记）。

## 有效期 (Sector 5, Block 1)

```
00 00 00 00 00 00 00 00 │ 01 00 │ 17 3B │ FF FF │ 00 00
├──────── 预留 ────────┤ ├建筑信息┤ ├23:59─┤ ├永久─┤ ├填充─┤
```

## 使用

```bash
# 从 UID 算密钥
python3 ickezhan_key.py key A1B2C342

# 从 UID + 模板 dump 生成通层卡
python3 ickezhan_key.py dump A1B2C342 --tongceng -o new_card.dump

# 生成单楼层卡
python3 ickezhan_key.py dump A1B2C342 --building 01 --floor 1E -o card.dump
```

需要提供一个 `.dump` 模板文件（原始卡的完整 dump，用作空白扇区的基底）。

## 文件

| 文件 | 用途 |
|------|------|
| `ickezhan_key.py` | 密钥推导 + dump 生成 |
| `README.md` | 本文档 |

## 免责声明

本工具仅供学习研究。请遵守当地法律法规，不要用于未经授权的门禁/梯控卡修改。
