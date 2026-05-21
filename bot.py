"""
Discord NSFW Profile Moderation Bot
------------------------------------
Scans member avatars and banners for NSFW content, then DMs the bot owner
a report for manual review. Uses Falconsai/nsfw_image_detection (local AI).

Setup:
1. Copy .env.example to .env and fill in your values.
2. pip install -r requirements.txt
3. python bot.py
"""

import asyncio
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import aiohttp
import discord
from discord import app_commands
from discord.ext import commands
from dotenv import load_dotenv

from detector import DetectionResult, get_detector

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

load_dotenv()

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN")
OWNER_ID = int(os.getenv("OWNER_ID", "0"))
GUILD_ID = os.getenv("GUILD_ID")
NSFW_THRESHOLD = float(os.getenv("NSFW_THRESHOLD", "0.45"))

if not DISCORD_TOKEN:
    raise RuntimeError("DISCORD_TOKEN is not set in .env")
if OWNER_ID == 0:
    raise RuntimeError("OWNER_ID is not set in .env")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("nsfw_bot")

# ---------------------------------------------------------------------------
# Load NSFW model at startup (fail fast if broken)
# ---------------------------------------------------------------------------

logger.info("=" * 60)
logger.info("Initializing NSFW detection model...")
logger.info("=" * 60)

try:
    detector = get_detector()
    detector.load_model()
    logger.info("=" * 60)
    logger.info("Model ready. Starting Discord bot...")
    logger.info("=" * 60)
except Exception as e:
    logger.error(f"FATAL: Could not load NSFW model: {e}")
    logger.error("Make sure you ran: pip install transformers torch torchvision Pillow")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Bot Setup
# ---------------------------------------------------------------------------

intents = discord.Intents.default()
intents.members = True  # Required to iterate guild members
intents.presences = False
intents.message_content = False

bot = commands.Bot(
    command_prefix="!",  # Unused, all commands are slash-only
    intents=intents,
    chunk_guilds_at_startup=False,
    help_command=None,  # Disable !help
)

# Security: track failed command attempts
_failed_attempts: dict[int, list[float]] = {}  # user_id -> list of timestamps
MAX_FAILED_ATTEMPTS = 3  # Alert owner after this many attempts
ATTEMPT_WINDOW = 60  # Seconds window for tracking


@bot.tree.interaction_check
async def global_interaction_check(interaction: discord.Interaction) -> bool:
    """Global security gate. Only OWNER_ID can interact with the bot."""
    if interaction.user.id == OWNER_ID:
        return True

    # Track unauthorized attempts
    user_id = interaction.user.id
    now = time.time()

    if user_id not in _failed_attempts:
        _failed_attempts[user_id] = []
    _failed_attempts[user_id] = [t for t in _failed_attempts[user_id] if now - t < ATTEMPT_WINDOW]
    _failed_attempts[user_id].append(now)

    cmd_name = interaction.command.name if interaction.command else "unknown"
    logger.warning(
        f"SECURITY: Blocked {interaction.user} (ID: {user_id}) "
        f"from /{cmd_name} in {interaction.guild}"
    )

    # Alert owner if someone is spamming
    if len(_failed_attempts[user_id]) >= MAX_FAILED_ATTEMPTS:
        await alert_owner_security(
            "Repeated Unauthorized Access",
            f"**{interaction.user}** (`{user_id}`) tried to use `/{cmd_name}` "
            f"**{len(_failed_attempts[user_id])} times** in {ATTEMPT_WINDOW}s.\n"
            f"Server: **{interaction.guild.name if interaction.guild else 'DM'}**"
        )
        _failed_attempts[user_id] = []

    await interaction.response.send_message(
        "\U0001f6ab This bot is private. You are not authorized.",
        ephemeral=True,
    )
    return False


# Store the most recent scan results for /ban_flagged
last_scan_results: dict[int, list[dict]] = {}

# ---------------------------------------------------------------------------
# Scan State Persistence (survives bot restarts)
# ---------------------------------------------------------------------------

SCAN_STATE_DIR = Path(__file__).parent / "scan_data"
SCAN_STATE_DIR.mkdir(exist_ok=True)


def _state_file(guild_id: int) -> Path:
    return SCAN_STATE_DIR / f"{guild_id}.json"


def load_scan_state(guild_id: int) -> dict:
    """Load saved scan state for a guild. Returns empty state if none exists."""
    path = _state_file(guild_id)
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            logger.info(f"Loaded scan state for guild {guild_id}: "
                        f"{len(data.get('scanned_ids', []))} already scanned, "
                        f"{len(data.get('flagged_users', []))} flagged")
            return data
        except Exception as e:
            logger.warning(f"Failed to load scan state: {e}")
    return {"scanned_ids": [], "flagged_users": [], "scan_errors": []}


def save_scan_state(guild_id: int, scanned_ids: list[int], flagged_users: list[dict], scan_errors: list[dict]):
    """Save current scan progress to disk."""
    path = _state_file(guild_id)
    data = {
        "scanned_ids": scanned_ids,
        "flagged_users": flagged_users,
        "scan_errors": scan_errors,
        "last_updated": datetime.now(timezone.utc).isoformat(),
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def clear_scan_state(guild_id: int):
    """Delete saved scan state for a guild (after scan completes or /ban_flagged)."""
    path = _state_file(guild_id)
    if path.exists():
        path.unlink()
        logger.info(f"Cleared scan state for guild {guild_id}")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


# Security: track failed command attempts
_failed_attempts: dict[int, list[float]] = {}  # user_id -> list of timestamps
MAX_FAILED_ATTEMPTS = 3  # Max attempts before alerting owner
ATTEMPT_WINDOW = 60  # Seconds to track attempts


def is_authorized(interaction: discord.Interaction) -> bool:
    """Check if the user is the bot owner. Only OWNER_ID can use commands."""
    return interaction.user.id == OWNER_ID


async def alert_owner_security(event: str, details: str):
    """Send a security alert to the bot owner via DM."""
    try:
        owner = await bot.fetch_user(OWNER_ID)
        dm = await owner.create_dm()
        embed = discord.Embed(
            title="\U0001f6e1\ufe0f Security Alert",
            description=details,
            color=0xFF0000,
            timestamp=datetime.now(timezone.utc),
        )
        embed.add_field(name="Event", value=event, inline=False)
        embed.set_footer(text="NSFW Bot Security")
        await dm.send(embed=embed)
    except Exception as e:
        logger.error(f"Failed to send security alert: {e}")


async def download_image(session: aiohttp.ClientSession, url: str) -> Optional[bytes]:
    """Download an image with retry logic for rate limits."""
    for attempt in range(3):
        try:
            async with session.get(url) as resp:
                if resp.status == 200:
                    data = await resp.read()
                    logger.info(f"    Downloaded {len(data)} bytes from {url[:80]}...")
                    return data
                elif resp.status == 429:
                    retry_after = float(resp.headers.get("Retry-After", "5"))
                    logger.warning(f"    Rate limited, waiting {retry_after}s")
                    await asyncio.sleep(retry_after)
                    continue
                else:
                    logger.warning(f"    HTTP {resp.status} for {url[:80]}")
                    return None
        except Exception as e:
            logger.error(f"    Download error (attempt {attempt+1}): {e}")
            if attempt < 2:
                await asyncio.sleep(2)
    return None


def get_avatar_url(user: discord.User) -> Optional[str]:
    """Get avatar URL at 1024px PNG for best detection accuracy."""
    if user.avatar:
        return str(user.avatar.with_size(1024).with_format("png"))
    return None


def get_banner_url(user: discord.User) -> Optional[str]:
    """Get banner URL at max size (requires fetched user object)."""
    if user.banner:
        return str(user.banner.with_size(4096).with_format("png"))
    return None


async def scan_image(image_bytes: bytes) -> DetectionResult:
    """Run NSFW detection on image bytes using the pre-loaded model."""
    return await detector.detect_nsfw(image_bytes, NSFW_THRESHOLD)


def build_report_embeds(
    guild_name: str,
    total_scanned: int,
    flagged_users: list[dict],
    scan_errors: list[dict],
) -> list[discord.Embed]:
    """Build modern Discord embeds for the scan report."""
    now = datetime.now(timezone.utc)
    embeds = []

    # --- Header embed ---
    if flagged_users:
        color = 0xFF3B3B  # Red
        status_icon = "\U0001f6a8"
    else:
        color = 0x2ECC71  # Green
        status_icon = "\u2705"

    header = discord.Embed(
        title=f"{status_icon}  NSFW Profile Scan Report",
        color=color,
        timestamp=now,
    )
    header.add_field(name="\U0001f3e0 Server", value=guild_name, inline=True)
    header.add_field(name="\U0001f465 Scanned", value=str(total_scanned), inline=True)
    header.add_field(name="\U0001f6a9 Flagged", value=str(len(flagged_users)), inline=True)
    header.add_field(name="\U0001f3af Threshold", value=f"{NSFW_THRESHOLD:.0%}", inline=True)
    header.add_field(name="\u26a0\ufe0f Errors", value=str(len(scan_errors)), inline=True)
    header.add_field(name="\u200b", value="\u200b", inline=True)  # spacer

    if not flagged_users:
        header.description = "*No NSFW profiles detected. Server looks clean!*"

    header.set_footer(text="NSFW Moderation Bot \u2022 Use /ban_flagged to take action")
    embeds.append(header)

    # --- One embed per flagged user (max 10 per message batch) ---
    for i, ud in enumerate(flagged_users, 1):
        highest = max(ud.get("avatar_score", 0), ud.get("banner_score", 0))

        # Color gradient based on score
        if highest >= 0.9:
            user_color = 0xFF0000  # Bright red
        elif highest >= 0.7:
            user_color = 0xFF6B35  # Orange-red
        else:
            user_color = 0xFFA500  # Orange

        embed = discord.Embed(
            title=f"#{i}  {ud['username']}",
            color=user_color,
        )

        # Score bar visualization
        score_pct = int(highest * 100)
        filled = score_pct // 10
        bar = "\U0001f7e5" * filled + "\u2b1b" * (10 - filled)

        embed.add_field(
            name="Confidence",
            value=f"{bar}  **{score_pct}%**",
            inline=False,
        )

        # Avatar status
        av_flag = ud.get("avatar_flagged", False)
        av_score = ud.get("avatar_score", 0)
        av_status = f"\U0001f534 **NSFW** ({av_score:.1%})" if av_flag else f"\U0001f7e2 Clean ({av_score:.1%})"
        embed.add_field(name="Avatar", value=av_status, inline=True)

        # Banner status
        bn_flag = ud.get("banner_flagged", False)
        bn_score = ud.get("banner_score", 0)
        if ud.get("banner_url"):
            bn_status = f"\U0001f534 **NSFW** ({bn_score:.1%})" if bn_flag else f"\U0001f7e2 Clean ({bn_score:.1%})"
        else:
            bn_status = "\u2796 None"
        embed.add_field(name="Banner", value=bn_status, inline=True)

        # User info
        embed.add_field(name="\u200b", value="\u200b", inline=True)  # spacer
        embed.add_field(name="User ID", value=f"`{ud['user_id']}`", inline=True)
        embed.add_field(name="Mention", value=f"<@{ud['user_id']}>", inline=True)
        embed.add_field(name="\u200b", value="\u200b", inline=True)  # spacer

        # Links
        links = []
        if ud.get("avatar_url"):
            links.append(f"[\U0001f5bc Avatar Link]({ud['avatar_url']})")
        if ud.get("banner_url"):
            links.append(f"[\U0001f3de Banner Link]({ud['banner_url']})")
        if links:
            embed.add_field(name="Assets", value=" \u2022 ".join(links), inline=False)

        embeds.append(embed)

    # --- Errors embed (if any) ---
    if scan_errors:
        err_embed = discord.Embed(
            title="\u26a0\ufe0f  Scan Errors",
            color=0xFEE75C,  # Yellow
            description="\n".join(
                f"\u2022 **{e['username']}** (`{e['user_id']}`)\n  {e['error']}"
                for e in scan_errors[:10]  # Cap at 10
            ),
        )
        if len(scan_errors) > 10:
            err_embed.set_footer(text=f"...and {len(scan_errors) - 10} more errors")
        embeds.append(err_embed)

    return embeds


async def send_report_dm(user: discord.User, embeds: list[discord.Embed]):
    """Send embeds to user via DM, batching 10 at a time (Discord limit)."""
    dm_channel = await user.create_dm()
    # Discord allows max 10 embeds per message
    for i in range(0, len(embeds), 10):
        batch = embeds[i:i + 10]
        await dm_channel.send(embeds=batch)
        await asyncio.sleep(0.5)


# ---------------------------------------------------------------------------
# Slash Commands
# ---------------------------------------------------------------------------


@bot.tree.command(name="scan_profiles", description="Scan all non-bot members for NSFW avatars/banners")
async def scan_profiles(interaction: discord.Interaction):
    if not is_authorized(interaction):
        await interaction.response.send_message("\u274c No permission.", ephemeral=True)
        return

    guild = interaction.guild
    if not guild:
        await interaction.response.send_message("\u274c Use in a server.", ephemeral=True)
        return

    await interaction.response.send_message(
        embed=discord.Embed(
            title="\U0001f50d Scanning Profiles",
            description=f"Scanning **{guild.name}**...\nThis may take a moment.",
            color=0x5865F2,
        ),
        ephemeral=True,
    )

    # Load previous scan state (resume from where we left off)
    state = load_scan_state(guild.id)
    already_scanned_ids = set(state["scanned_ids"])
    flagged_users = list(state["flagged_users"])
    scan_errors = list(state["scan_errors"])
    total_scanned = len(already_scanned_ids)

    async with aiohttp.ClientSession() as session:
        # Populate member cache via gateway (requires Members intent)
        members = []
        try:
            if not guild.chunked:
                await guild.chunk(cache=True)
            members = [m for m in guild.members if not m.bot]
        except Exception as e:
            logger.error(f"Failed to chunk guild members: {e}", exc_info=True)
            # Fallback: try the HTTP API
            try:
                async for member in guild.fetch_members(limit=None):
                    if not member.bot:
                        members.append(member)
            except Exception as e2:
                logger.error(f"fetch_members also failed: {e2}", exc_info=True)
                await interaction.edit_original_response(
                    embed=discord.Embed(
                        title="\u274c Error",
                        description=(
                            f"Could not fetch members for this server.\n"
                            f"Error: `{e2}`\n\n"
                            f"Make sure:\n"
                            f"1. The bot has **Server Members Intent** enabled in the [Developer Portal](https://discord.com/developers/applications)\n"
                            f"2. **Restart the bot** after enabling the intent\n"
                            f"3. The bot is actually in this server (try kicking and re-inviting)"
                        ),
                        color=0xFF3B3B,
                    ),
                )
                return

        total_members = len(members)
        if total_members == 0:
            await interaction.edit_original_response(
                embed=discord.Embed(
                    title="\u274c No Members Found",
                    description="Could not find any non-bot members to scan.",
                    color=0xFF3B3B,
                ),
            )
            return

        logger.info(f"Scanning {total_members} non-bot members in {guild.name}")

        # Pre-open DM channel for live flagging
        owner_dm = None

        # Timing for ETA
        scan_start_time = time.time()

        for idx, member in enumerate(members):
            # Skip already-scanned users (from previous run)
            if member.id in already_scanned_ids:
                continue

            total_scanned += 1
            user_data = {
                "username": str(member),
                "display_name": member.display_name,
                "user_id": member.id,
                "avatar_flagged": False,
                "avatar_score": 0.0,
                "banner_flagged": False,
                "banner_score": 0.0,
                "avatar_url": None,
                "banner_url": None,
            }

            try:
                # Fetch user with rate limit retry
                full_user = None
                for attempt in range(5):
                    try:
                        full_user = await bot.fetch_user(member.id)
                        break
                    except discord.HTTPException as e:
                        if e.status == 429:
                            retry_after = float(getattr(e, "retry_after", 5 * (attempt + 1)))
                            logger.warning(f"    Rate limited (attempt {attempt+1}), waiting {retry_after}s...")
                            await asyncio.sleep(retry_after)
                        else:
                            raise

                if full_user is None:
                    logger.warning(f"[{idx+1}/{total_members}] Skipped {member} - could not fetch")
                    continue

                logger.info(f"[{idx+1}/{total_members}] {member} (ID: {member.id})")

                # --- Avatar ---
                avatar_url = get_avatar_url(full_user)
                if avatar_url:
                    user_data["avatar_url"] = avatar_url
                    img_bytes = await download_image(session, avatar_url)
                    if img_bytes:
                        result = await scan_image(img_bytes)
                        if result.error:
                            logger.error(f"    AVATAR ERROR: {result.error}")
                            scan_errors.append({
                                "username": str(member),
                                "user_id": member.id,
                                "error": f"Avatar: {result.error}",
                            })
                        else:
                            user_data["avatar_flagged"] = result.is_nsfw
                            user_data["avatar_score"] = result.score
                        del img_bytes
                else:
                    logger.info(f"    No custom avatar")

                # --- Banner ---
                banner_url = get_banner_url(full_user)
                if banner_url:
                    user_data["banner_url"] = banner_url
                    img_bytes = await download_image(session, banner_url)
                    if img_bytes:
                        result = await scan_image(img_bytes)
                        if result.error:
                            logger.error(f"    BANNER ERROR: {result.error}")
                            scan_errors.append({
                                "username": str(member),
                                "user_id": member.id,
                                "error": f"Banner: {result.error}",
                            })
                        else:
                            user_data["banner_flagged"] = result.is_nsfw
                            user_data["banner_score"] = result.score
                        del img_bytes
                else:
                    logger.info(f"    No banner")

                # Flag?
                if user_data["avatar_flagged"] or user_data["banner_flagged"]:
                    logger.info(f"    >>> FLAGGED (avatar={user_data['avatar_score']}, banner={user_data['banner_score']})")
                    flagged_users.append(user_data)

                    # Live DM
                    try:
                        highest = max(user_data["avatar_score"], user_data["banner_score"])
                        score_pct = int(highest * 100)
                        filled = score_pct // 10
                        bar = "\U0001f7e5" * filled + "\u2b1b" * (10 - filled)

                        live_embed = discord.Embed(
                            title=f"\U0001f6a8 Flagged: {user_data['username']}",
                            color=0xFF0000 if highest >= 0.9 else 0xFF6B35,
                            timestamp=datetime.now(timezone.utc),
                        )
                        live_embed.add_field(name="Score", value=f"{bar} **{score_pct}%**", inline=False)
                        live_embed.add_field(
                            name="Avatar",
                            value=f"\U0001f534 NSFW ({user_data['avatar_score']:.1%})" if user_data["avatar_flagged"] else f"\U0001f7e2 Clean ({user_data['avatar_score']:.1%})",
                            inline=True,
                        )
                        live_embed.add_field(
                            name="Banner",
                            value=(f"\U0001f534 NSFW ({user_data['banner_score']:.1%})" if user_data["banner_flagged"] else f"\U0001f7e2 Clean ({user_data['banner_score']:.1%})") if user_data.get("banner_url") else "\u2796 None",
                            inline=True,
                        )
                        live_embed.add_field(name="User ID", value=f"`{user_data['user_id']}`", inline=False)

                        links = []
                        if user_data.get("avatar_url"):
                            links.append(f"[\U0001f5bc Avatar]({user_data['avatar_url']})")
                        if user_data.get("banner_url"):
                            links.append(f"[\U0001f3de Banner]({user_data['banner_url']})")
                        if links:
                            live_embed.add_field(name="Assets", value=" \u2022 ".join(links), inline=False)

                        live_embed.set_footer(text=f"Scan: {idx+1}/{total_members} \u2022 {guild.name}")

                        if not owner_dm:
                            owner_user = await bot.fetch_user(OWNER_ID)
                            owner_dm = await owner_user.create_dm()
                        await owner_dm.send(embed=live_embed)
                    except Exception as e:
                        logger.warning(f"    Failed to live-DM: {e}")

                else:
                    logger.info(f"    Clean (avatar={user_data['avatar_score']}, banner={user_data['banner_score']})")

                # Mark as scanned
                already_scanned_ids.add(member.id)

            except discord.NotFound:
                already_scanned_ids.add(member.id)  # Don't retry missing users
            except discord.HTTPException as e:
                if e.status == 429:
                    retry_after = float(getattr(e, "retry_after", 30))
                    logger.warning(f"    Hard rate limit, sleeping {retry_after}s...")
                    await asyncio.sleep(retry_after)
                else:
                    scan_errors.append({"username": str(member), "user_id": member.id, "error": f"API: {e}"})
            except Exception as e:
                logger.error(f"    Error for {member}: {e}", exc_info=True)
                scan_errors.append({"username": str(member), "user_id": member.id, "error": str(e)})

            # Progress update every 100 members
            if (idx + 1) % 100 == 0 or (idx + 1) == total_members:
                # Save progress to disk every 100 users
                save_scan_state(guild.id, list(already_scanned_ids), flagged_users, scan_errors)

                try:
                    pct = int((len(already_scanned_ids) / total_members) * 100)
                    prog_filled = pct // 10
                    prog_bar = "\U0001f7e6" * prog_filled + "\u2b1b" * (10 - prog_filled)

                    # ETA calculation
                    elapsed = time.time() - scan_start_time
                    scanned_this_run = total_scanned - len(state["scanned_ids"])
                    remaining_members = total_members - len(already_scanned_ids)
                    if scanned_this_run > 0:
                        per_user = elapsed / scanned_this_run
                        remaining = per_user * remaining_members
                        if remaining >= 3600:
                            eta_str = f"{remaining / 3600:.1f} hours"
                        elif remaining >= 60:
                            eta_str = f"{int(remaining // 60)}m {int(remaining % 60)}s"
                        else:
                            eta_str = f"{int(remaining)}s"
                    else:
                        eta_str = "calculating..."

                    resumed_text = ""
                    if len(state["scanned_ids"]) > 0:
                        resumed_text = f"\n\u267b\ufe0f Resumed ({len(state['scanned_ids'])} previously scanned)"

                    await interaction.edit_original_response(
                        embed=discord.Embed(
                            title="\U0001f50d Scanning Profiles",
                            description=(
                                f"{prog_bar}  **{pct}%**\n"
                                f"`{len(already_scanned_ids)}/{total_members}` members scanned\n"
                                f"\U0001f6a9 `{len(flagged_users)}` flagged so far\n"
                                f"\u23f1\ufe0f ETA: **{eta_str}**"
                                f"{resumed_text}"
                            ),
                            color=0x5865F2,
                        ),
                    )
                except discord.HTTPException:
                    await asyncio.sleep(5)

            # Rate limit delay - 1s per user to avoid hitting Discord limits
            await asyncio.sleep(1.0)

    # Store for /ban_flagged
    last_scan_results[guild.id] = flagged_users

    # Save final state and clear (scan complete)
    save_scan_state(guild.id, list(already_scanned_ids), flagged_users, scan_errors)

    # Build and DM report as embeds
    embeds = build_report_embeds(guild.name, total_scanned, flagged_users, scan_errors)
    try:
        owner = await bot.fetch_user(OWNER_ID)
        await send_report_dm(owner, embeds)
    except Exception as e:
        logger.error(f"Failed to DM owner: {e}")

    await interaction.edit_original_response(
        embed=discord.Embed(
            title="\u2705 Scan Complete",
            description=(
                f"**{total_scanned}** members scanned\n"
                f"**{len(flagged_users)}** flagged\n\n"
                f"Report sent to your DMs."
            ),
            color=0x2ECC71 if not flagged_users else 0xFF3B3B,
        ),
    )
    logger.info(f"Scan complete: {total_scanned} scanned, {len(flagged_users)} flagged, {len(scan_errors)} errors")


@bot.tree.command(name="scan_user", description="Scan one user's avatar and banner")
@app_commands.describe(user="The user to scan")
async def scan_user(interaction: discord.Interaction, user: discord.Member):
    if not is_authorized(interaction):
        await interaction.response.send_message("\u274c No permission.", ephemeral=True)
        return

    await interaction.response.defer(ephemeral=True)

    async with aiohttp.ClientSession() as session:
        try:
            full_user = await bot.fetch_user(user.id)

            avatar_score = 0.0
            avatar_flagged = False
            banner_score = 0.0
            banner_flagged = False
            avatar_url_str = None
            banner_url_str = None

            avatar_url = get_avatar_url(full_user)
            if avatar_url:
                avatar_url_str = avatar_url
                img_bytes = await download_image(session, avatar_url)
                if img_bytes:
                    result = await scan_image(img_bytes)
                    avatar_score = result.score
                    avatar_flagged = result.is_nsfw
                    del img_bytes

            banner_url = get_banner_url(full_user)
            if banner_url:
                banner_url_str = banner_url
                img_bytes = await download_image(session, banner_url)
                if img_bytes:
                    result = await scan_image(img_bytes)
                    banner_score = result.score
                    banner_flagged = result.is_nsfw
                    del img_bytes

            # Build embed
            highest = max(avatar_score, banner_score)
            if avatar_flagged or banner_flagged:
                color = 0xFF3B3B
                verdict = "\U0001f6a8 NSFW Detected"
            else:
                color = 0x2ECC71
                verdict = "\u2705 Clean"

            embed = discord.Embed(
                title=f"Scan Result: {user.display_name}",
                description=f"**Verdict: {verdict}**",
                color=color,
                timestamp=datetime.now(timezone.utc),
            )

            # Score bar
            score_pct = int(highest * 100)
            filled = score_pct // 10
            bar = "\U0001f7e5" * filled + "\u2b1b" * (10 - filled)
            embed.add_field(name="Risk Score", value=f"{bar}  **{score_pct}%**", inline=False)

            # Avatar
            av_status = f"\U0001f534 NSFW ({avatar_score:.1%})" if avatar_flagged else f"\U0001f7e2 Clean ({avatar_score:.1%})"
            embed.add_field(name="Avatar", value=av_status if avatar_url else "\u2796 None", inline=True)

            # Banner
            bn_status = f"\U0001f534 NSFW ({banner_score:.1%})" if banner_flagged else f"\U0001f7e2 Clean ({banner_score:.1%})"
            embed.add_field(name="Banner", value=bn_status if banner_url else "\u2796 None", inline=True)

            embed.add_field(name="User ID", value=f"`{user.id}`", inline=False)

            # Links
            links = []
            if avatar_url_str:
                links.append(f"[\U0001f5bc Avatar]({avatar_url_str})")
            if banner_url_str:
                links.append(f"[\U0001f3de Banner]({banner_url_str})")
            if links:
                embed.add_field(name="Assets", value=" \u2022 ".join(links), inline=False)

            embed.set_thumbnail(url=avatar_url_str or user.default_avatar.url)
            embed.set_footer(text="NSFW Moderation Bot")

            await interaction.followup.send(embed=embed, ephemeral=True)

        except Exception as e:
            await interaction.followup.send(f"\u274c Error: {e}", ephemeral=True)


@bot.tree.command(name="scan_reset", description="Clear saved scan progress and start fresh next time")
async def scan_reset(interaction: discord.Interaction):
    if not is_authorized(interaction):
        await interaction.response.send_message("\u274c No permission.", ephemeral=True)
        return

    guild = interaction.guild
    if not guild:
        await interaction.response.send_message("\u274c Use in a server.", ephemeral=True)
        return

    clear_scan_state(guild.id)
    last_scan_results.pop(guild.id, None)

    await interaction.response.send_message(
        embed=discord.Embed(
            title="\U0001f5d1\ufe0f Scan Reset",
            description="Scan progress cleared. Next `/scan_profiles` will start from scratch.",
            color=0x5865F2,
        ),
        ephemeral=True,
    )


@bot.tree.command(name="ban_flagged", description="Ban flagged users from last scan (with confirmation)")
async def ban_flagged(interaction: discord.Interaction):
    if not is_authorized(interaction):
        await interaction.response.send_message("\u274c No permission.", ephemeral=True)
        return

    guild = interaction.guild
    if not guild:
        await interaction.response.send_message("\u274c Use in a server.", ephemeral=True)
        return

    flagged = last_scan_results.get(guild.id, [])
    if not flagged:
        await interaction.response.send_message(
            "\u274c No flagged users. Run `/scan_profiles` first.", ephemeral=True
        )
        return

    user_list = "\n".join(
        f"\u2022 **{u['username']}** (`{u['user_id']}`) - score: {max(u['avatar_score'], u['banner_score']):.4f}"
        for u in flagged
    )

    view = ConfirmBanView(flagged, guild, interaction.user)
    await interaction.response.send_message(
        f"\u26a0\ufe0f **Ban {len(flagged)} user(s)?**\n\n{user_list}\n\n"
        f"**Reason:** NSFW profile detected; manually reviewed.\n\n"
        f"Click **Confirm** or **Cancel**.",
        view=view,
        ephemeral=True,
    )


class ConfirmBanView(discord.ui.View):
    def __init__(self, flagged_users, guild, author):
        super().__init__(timeout=60)
        self.flagged_users = flagged_users
        self.guild = guild
        self.author = author

    @discord.ui.button(label="Confirm Ban", style=discord.ButtonStyle.danger, emoji="\U0001f528")
    async def confirm(self, interaction: discord.Interaction, button: discord.ui.Button):
        if interaction.user.id != self.author.id:
            await interaction.response.send_message("\u274c Only invoker can confirm.", ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        banned = 0
        failed = []
        reason = "NSFW profile image/banner detected by moderation scan; manually reviewed."

        for ud in self.flagged_users:
            try:
                await self.guild.ban(discord.Object(id=ud["user_id"]), reason=reason, delete_message_days=0)
                banned += 1
                await asyncio.sleep(1)
            except discord.Forbidden:
                failed.append(f"{ud['username']}: Missing permissions")
            except discord.HTTPException as e:
                failed.append(f"{ud['username']}: {e}")

        last_scan_results.pop(self.guild.id, None)
        msg = f"\u2705 Banned {banned}/{len(self.flagged_users)}."
        if failed:
            msg += "\n\n\u274c Failed:\n" + "\n".join(f"\u2022 {f}" for f in failed)
        await interaction.followup.send(msg, ephemeral=True)
        self.stop()

    @discord.ui.button(label="Cancel", style=discord.ButtonStyle.secondary, emoji="\u274c")
    async def cancel(self, interaction: discord.Interaction, button: discord.ui.Button):
        if interaction.user.id != self.author.id:
            await interaction.response.send_message("\u274c Only invoker can cancel.", ephemeral=True)
            return
        await interaction.response.edit_message(content="\u274c Cancelled.", view=None)
        self.stop()


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


@bot.event
async def on_ready():
    logger.info(f"Logged in as {bot.user} (ID: {bot.user.id})")
    logger.info(f"Owner: {OWNER_ID} | Threshold: {NSFW_THRESHOLD}")

    # Load any saved scan states into memory
    for state_file in SCAN_STATE_DIR.glob("*.json"):
        try:
            guild_id = int(state_file.stem)
            state = load_scan_state(guild_id)
            if state["flagged_users"]:
                last_scan_results[guild_id] = state["flagged_users"]
                logger.info(f"Restored {len(state['flagged_users'])} flagged users for guild {guild_id}")
        except (ValueError, Exception) as e:
            logger.warning(f"Failed to restore state from {state_file}: {e}")

    if GUILD_ID:
        guild_obj = discord.Object(id=int(GUILD_ID))
        bot.tree.copy_global_to(guild=guild_obj)
        await bot.tree.sync(guild=guild_obj)
        logger.info(f"Commands synced to guild {GUILD_ID}")
    else:
        await bot.tree.sync()
        logger.info("Commands synced globally")


@bot.event
async def on_member_join(member: discord.Member):
    """Auto-scan new members when they join a server the bot is in."""
    if member.bot:
        return

    logger.info(f"New member joined {member.guild.name}: {member} (ID: {member.id}) - scanning...")

    try:
        full_user = await bot.fetch_user(member.id)

        async with aiohttp.ClientSession() as session:
            avatar_flagged = False
            avatar_score = 0.0
            banner_flagged = False
            banner_score = 0.0
            avatar_url = get_avatar_url(full_user)
            banner_url = get_banner_url(full_user)

            # Scan avatar
            if avatar_url:
                img_bytes = await download_image(session, avatar_url)
                if img_bytes:
                    result = await scan_image(img_bytes)
                    if not result.error:
                        avatar_flagged = result.is_nsfw
                        avatar_score = result.score
                    del img_bytes

            # Scan banner
            if banner_url:
                img_bytes = await download_image(session, banner_url)
                if img_bytes:
                    result = await scan_image(img_bytes)
                    if not result.error:
                        banner_flagged = result.is_nsfw
                        banner_score = result.score
                    del img_bytes

        # If flagged, DM owner and add to flag list
        if avatar_flagged or banner_flagged:
            logger.info(f"  NEW MEMBER FLAGGED: {member} (avatar={avatar_score}, banner={banner_score})")

            user_data = {
                "username": str(member),
                "display_name": member.display_name,
                "user_id": member.id,
                "avatar_flagged": avatar_flagged,
                "avatar_score": avatar_score,
                "banner_flagged": banner_flagged,
                "banner_score": banner_score,
                "avatar_url": avatar_url,
                "banner_url": banner_url,
            }

            # Add to flag list
            guild_id = member.guild.id
            if guild_id not in last_scan_results:
                last_scan_results[guild_id] = []
            last_scan_results[guild_id].append(user_data)

            # Update persisted state
            state = load_scan_state(guild_id)
            state["flagged_users"].append(user_data)
            if member.id not in state["scanned_ids"]:
                state["scanned_ids"].append(member.id)
            save_scan_state(guild_id, state["scanned_ids"], state["flagged_users"], state["scan_errors"])

            # DM owner
            highest = max(avatar_score, banner_score)
            score_pct = int(highest * 100)
            filled = score_pct // 10
            bar = "\U0001f7e5" * filled + "\u2b1b" * (10 - filled)

            embed = discord.Embed(
                title=f"\U0001f6a8 New Member Flagged: {member}",
                description=f"Just joined **{member.guild.name}**",
                color=0xFF0000 if highest >= 0.9 else 0xFF6B35,
                timestamp=datetime.now(timezone.utc),
            )
            embed.add_field(name="Score", value=f"{bar} **{score_pct}%**", inline=False)
            embed.add_field(
                name="Avatar",
                value=f"\U0001f534 NSFW ({avatar_score:.1%})" if avatar_flagged else f"\U0001f7e2 Clean ({avatar_score:.1%})",
                inline=True,
            )
            embed.add_field(
                name="Banner",
                value=(f"\U0001f534 NSFW ({banner_score:.1%})" if banner_flagged else f"\U0001f7e2 Clean ({banner_score:.1%})") if banner_url else "\u2796 None",
                inline=True,
            )
            embed.add_field(name="User ID", value=f"`{member.id}`", inline=False)

            links = []
            if avatar_url:
                links.append(f"[\U0001f5bc Avatar]({avatar_url})")
            if banner_url:
                links.append(f"[\U0001f3de Banner]({banner_url})")
            if links:
                embed.add_field(name="Assets", value=" \u2022 ".join(links), inline=False)

            embed.set_footer(text=f"Auto-scan on join \u2022 {member.guild.name}")

            try:
                owner = await bot.fetch_user(OWNER_ID)
                dm = await owner.create_dm()
                await dm.send(embed=embed)
            except Exception as e:
                logger.warning(f"Failed to DM owner about new flagged member: {e}")
        else:
            logger.info(f"  New member clean: {member} (avatar={avatar_score}, banner={banner_score})")

    except Exception as e:
        logger.error(f"Error scanning new member {member}: {e}", exc_info=True)


@bot.event
async def on_member_remove(member: discord.Member):
    """
    When a member leaves/is kicked/banned, remove them from the flagged list.
    Also detect if the BOT itself is being removed.
    """
    # If the bot itself is being removed, alert owner
    if member.id == bot.user.id:
        logger.warning(f"SECURITY: Bot was removed from {member.guild.name} (ID: {member.guild.id})")
        await alert_owner_security(
            "Bot Removed",
            f"The bot was kicked/banned from **{member.guild.name}** (`{member.guild.id}`)."
        )
        return

    guild_id = member.guild.id
    if guild_id in last_scan_results:
        before_count = len(last_scan_results[guild_id])
        last_scan_results[guild_id] = [
            u for u in last_scan_results[guild_id] if u["user_id"] != member.id
        ]
        after_count = len(last_scan_results[guild_id])
        if after_count < before_count:
            logger.info(f"Removed {member} (ID: {member.id}) from flagged list (left/kicked/banned)")

            # Also update the persisted state
            state = load_scan_state(guild_id)
            state["flagged_users"] = last_scan_results[guild_id]
            save_scan_state(guild_id, state["scanned_ids"], state["flagged_users"], state["scan_errors"])

            try:
                owner = await bot.fetch_user(OWNER_ID)
                dm = await owner.create_dm()
                embed = discord.Embed(
                    title="\u2705 Flagged User Removed",
                    description=(
                        f"**{member}** (`{member.id}`) was kicked/banned/left "
                        f"**{member.guild.name}** and has been removed from the flag list.\n\n"
                        f"Remaining flagged: **{after_count}**"
                    ),
                    color=0x2ECC71,
                )
                await dm.send(embed=embed)
            except Exception as e:
                logger.warning(f"Failed to notify owner about removed flag: {e}")


@bot.event
async def on_guild_role_update(before: discord.Role, after: discord.Role):
    """Alert owner if the bot's role permissions are changed."""
    guild = after.guild
    bot_member = guild.get_member(bot.user.id)
    if bot_member and after in bot_member.roles:
        # Check if permissions were reduced
        if before.permissions != after.permissions:
            removed = []
            if before.permissions.ban_members and not after.permissions.ban_members:
                removed.append("Ban Members")
            if before.permissions.kick_members and not after.permissions.kick_members:
                removed.append("Kick Members")
            if before.permissions.manage_roles and not after.permissions.manage_roles:
                removed.append("Manage Roles")
            if before.permissions.administrator and not after.permissions.administrator:
                removed.append("Administrator")

            if removed:
                logger.warning(f"SECURITY: Bot role permissions changed in {guild.name}: removed {removed}")
                await alert_owner_security(
                    "Role Permissions Changed",
                    f"Bot's role **{after.name}** in **{guild.name}** had permissions removed:\n"
                    f"{''.join(chr(8226) + ' ' + p + chr(10) for p in removed)}"
                )


@bot.event
async def on_guild_remove(guild: discord.Guild):
    """Bot was removed from a guild."""
    logger.warning(f"SECURITY: Bot removed from guild: {guild.name} (ID: {guild.id})")
    await alert_owner_security(
        "Bot Removed From Server",
        f"The bot was removed from **{guild.name}** (`{guild.id}`).\n"
        f"Members: {guild.member_count}"
    )


@bot.event
async def on_app_command_completion(interaction: discord.Interaction, command):
    """Log all successful command executions."""
    logger.info(
        f"Command executed: /{command.name} by {interaction.user} "
        f"(ID: {interaction.user.id}) in {interaction.guild}"
    )


# ---------------------------------------------------------------------------
# Entry
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    bot.run(DISCORD_TOKEN, log_handler=None)
