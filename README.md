# wxdata

从运行中的微信 4.x（Windows）本地读取数据：提取数据库口令、解密 SQLCipher 库、导出全部消息，含图片、语音、表情、文件等类型标记。
已支持最新 4.2.0.13 版本PC微信客户端

## 前提

- Windows 系统，微信 4.x 已登录并保持运行
- Python 3.10 及以上，执行 `pip install -r requirements.txt`
- 只能读取当前登录微信的用户数据

## 用法

```bash
# 1. 取口令，缓存在 ~/.wxdata/key.json，重启微信后仍可复用
python -m wxdata key

# 2. 解密 db_storage 下全部数据库到 data/decrypted/
python -m wxdata decrypt

# 3. 导出消息
python -m wxdata export --out data/messages.jsonl
python -m wxdata export --kinds text --since 1735689600

# 会话概览
python -m wxdata chats --top 50

# 指定账号，默认取数据库最大的账号
python -m wxdata --account wxid_abcd1234 export
```

## 媒体文件

- **语音**：存放在 `media_*.db` 的 `VoiceInfo.voice_data` 字段，格式为 SILK BLOB。执行 `python -m wxdata voices --out data/voices` 可转成 mp3，依赖 pilk 和 ffmpeg。
- **图片**：`msg/attach/<md5(会话)>/<月>/Img/*.dat` 为 V2 加密容器。`hardlink.db` 的 `image_hardlink_info_v4` 提供 `md5 -> file_name` 映射，`export` 据此用消息 XML 中的 `md5` 精确关联，把 `.dat` 路径写入 `media` 字段。密钥由 kvcomm 的 `code` 与 wxid 派生，算法见 `wxdata.imgcrypt`：`aes = MD5(str(code)+wxid)[:16]`，`xor = code & 0xFF`，缓存在 `~/.wxdata/imgkey.json`；用 `scripts/find_img_key.py` 获取。

  解密：`scripts/decrypt_img.py` 按 V2 布局还原（AES-128-ECB 首段 + 单字节 XOR 尾段），并按文件头识别 jpg/png/gif/webp：

  ```bash
  python scripts/find_img_key.py
  python scripts/decrypt_img.py --tree <账号>/msg/attach --out data/images
  ```

- **表情**：`cache/<月>/Emoticon/<前两位>/<md5>` 是另一套加密容器，ECB、CBC、XOR 均未解开，暂不支持。
- **视频**：`msg/video/<月>/<opaque_id>.mp4` 为明文。`video_hardlink_info_v4` 的 `file_name -> md5` 与消息 XML 中的 `md5` 精确对应，2025-09 后覆盖率约 96%。
- **文件**：`msg/file` 下为明文，按标题匹配。

## 输出格式

`export` 每行输出一条 JSON：

| 字段 | 说明 |
|---|---|
| `chat` / `chat_name` | 会话 wxid，群为 `xxx@chatroom`；备注或昵称 |
| `sender` / `sender_name` | 发送者 wxid；备注，`self` 表示是否本人 |
| `ts` / `local_id` | 秒级时间戳；会话内自增 ID |
| `type` / `subtype` | 微信基础类型；应用消息子类型 |
| `kind` | 归一化类型，如 text、image、voice、video、sticker、file、quote、system |
| `text` | 渲染后的可读文本，如 `[图片] 210KB`、`[文件] 报告.pdf (1.2MB)` |
| `media` | 媒体路径：视频为 `.mp4`、文件为原文件；图片为未解密的 `.dat` 容器，可用 `scripts/decrypt_img.py` 还原。其余类型为空 |

## 实现要点

- **口令**：内存结构为 `{ void* key_ptr; 0; 0x20; 0x2f; }`，指向 32 字节 passphrase，必须按 SQLCipher 口令模式校验，即 PBKDF2-HMAC-SHA512 256000 轮。
- **解密**：页大小 4096，reserve 80，AES-256-CBC，HMAC-SHA512。WAL 只接受与头部 salt 同世代的帧，叠加后执行 `integrity_check`，失败则回退为只解主文件。
- **消息**：`Msg_<md5(username)>` 表，`real_sender_id` 对应 `Name2Id.rowid`，`WCDB_CT_message_content=4` 表示 zstd 压缩。
- **媒体**：`msg/file`、`msg/video` 下的文件为明文；`msg/attach/**/Img/*.dat` 是微信私有格式，采用 AES-128-ECB 头段加单字节 XOR 尾段，由 `scripts/decrypt_img.py` 解密为 jpg/png 等明文。

## 注意

`~/.wxdata/key.json` 等同于微信数据的总钥匙，不要提交到仓库，也不要发给他人。
