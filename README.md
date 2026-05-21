# Discord NSFW Profile Moderation Bot

A Discord bot that scans member profile pictures and banners for NSFW content using NudeNet (local AI detection), then sends you a report for manual review. **No auto-banning** — you stay in control.

## Features

- `/scan_profiles` — Scan all non-bot members in the server
- `/scan_user @user` — Scan a single user's avatar and banner
- `/ban_flagged` — Ban users from the most recent scan (with confirmation prompt)
- DMs you a detailed report with usernames, IDs, confidence scores, and asset URLs
- Local NSFW detection via NudeNet (no external API keys needed)
- Handles animated avatars/banners (scans first frame)
- Rate limit handling with retries and delays
- No images stored permanently — downloaded, scanned, then deleted from memory

## Requirements

- Python 3.11+
- A Discord bot application with the following:
  - **Privileged Intents:** Server Members Intent enabled
  - **Bot Permissions:** Ban Members, Send Messages, Read Message History, Use Slash Commands
- ~500MB disk space for the NudeNet model (downloaded on first run)

## Setup

### 1. Create a Discord Application & Bot

1. Go to [Discord Developer Portal](https://discord.com/developers/applications)
2. Click **New Application**, give it a name
3. Go to **Bot** tab → Click **Add Bot**
4. Under **Privileged Gateway Intents**, enable:
   - ✅ Server Members Intent
5. Copy the bot token

### 2. Invite the Bot to Your Server

Go to **OAuth2 → URL Generator**:
- Scopes: `bot`, `applications.commands`
- Bot Permissions: `Ban Members`, `Send Messages`, `Read Message History`

Use the generated URL to invite the bot.

### 3. Configure Environment

```bash
cd discord-nsfw-bot
copy .env.example .env
```

Edit `.env` with your values:
```
DISCORD_TOKEN=your-bot-token-here
OWNER_ID=your-discord-user-id
GUILD_ID=your-server-id          # Optional, speeds up command sync
NSFW_THRESHOLD=0.75              # Adjust sensitivity (0.0-1.0)
```

**To get your User ID:** Enable Developer Mode in Discord settings → right-click your name → Copy User ID.

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

> **Note:** The first run will download the NudeNet ONNX model (~100-500MB). This only happens once.

### 5. Run the Bot

```bash
python bot.py
```

If you set `GUILD_ID`, slash commands appear instantly. Without it, global commands can take up to 1 hour to propagate.

## Usage

1. Run `/scan_profiles` in your server (admin or owner only)
2. Wait for the scan to complete (progress updates shown)
3. Check your DMs for the full report
4. Review flagged users manually
5. If you want to ban them, run `/ban_flagged` and click **Confirm**

## Configuration

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DISCORD_TOKEN` | ✅ | — | Bot token from Discord Developer Portal |
| `OWNER_ID` | ✅ | — | Your Discord user ID |
| `GUILD_ID` | ❌ | None | Server ID for instant command sync |
| `NSFW_THRESHOLD` | ❌ | 0.75 | Confidence threshold (lower = more sensitive) |

## Swapping the NSFW Detector

The detection system uses a clean interface (`BaseDetector` in `detector.py`). To use a different provider:

1. Create a new class inheriting from `BaseDetector`
2. Implement the `detect_nsfw(image_bytes, threshold)` method
3. Update `get_detector()` in `detector.py` to return your new class

Example providers you could implement:
- OpenAI Moderation API
- Google Cloud Vision SafeSearch
- Amazon Rekognition
- Custom TensorFlow/PyTorch model

## Security Notes

- Only server admins and the configured `OWNER_ID` can run commands
- Images are never stored on disk permanently (temp file created, scanned, immediately deleted)
- No explicit images are sent in DMs — only text reports with URLs
- Ban operations require explicit confirmation via button click

## Troubleshooting

- **Commands not showing up:** Wait up to 1 hour for global sync, or set `GUILD_ID` for instant sync
- **"Missing permissions" on ban:** Ensure the bot's role is higher than the users it's trying to ban
- **Slow scanning:** Normal — the bot adds delays between users to respect Discord rate limits
- **NudeNet model download fails:** Check your internet connection; the model downloads from GitHub releases
- **Low detection accuracy:** Adjust `NSFW_THRESHOLD` — lower values catch more but may have false positives
