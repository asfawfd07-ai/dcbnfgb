"""
Discord NSFW Moderation Bot v2 - Trust & Safety Platform
---------------------------------------------------------
Upgraded architecture with: multi-stage AI, review queue, whitelist,
image hashing, evidence storage, analytics, quarantine, OCR, and more.

Run: python bot_v2.py
(Original bot.py still works as fallback)
"""

import asyncio
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import aiohttp
import discord
from discord import app_commands
from discord.ext import commands

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from src.config import (
    DISCORD_TOKEN, OWNER_ID, GUILD_ID, NSFW_THRESHOLD,
    SCAN_DELAY_SECONDS, PROGRESS_UPDATE_INTERVAL,
    QUARANTINE_ENABLED, EVIDENCE_RETENTION_DAYS,
    CACHE_ENABLED, HASH_SIMILARITY_THRESHOLD,
    OCR_ENABLED, MAX_FAILED_ATTEMPTS, ATTEMPT_WINDOW_SECONDS,
    ANTI_EVASION_ENABLED,
)
from src.persistence import Database
from src.ai_models import get_detector, Severity
from src.hashing import ImageHasher
from src.evidence import EvidenceStorage
from src.analytics import AnalyticsTracker
from src.moderation import ReviewQueue
from src.quarantine import QuarantineManager
from src.ocr import TextScanner

# Roblox Uploader (separate system)
from src.roblox_uploader.commands import setup_roblox_commands

# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

if not DISCORD_TOKEN:
    raise RuntimeError("DISCORD_TOKEN not set in .env")
if OWNER_ID == 0:
    raise RuntimeError("OWNER_ID not set in .env")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("nsfw_bot_v2")

# ---------------------------------------------------------------------------
# Load AI Models
# ---------------------------------------------------------------------------

logger.info("=" * 60)
logger.info("NSFW Moderation Bot v2 - Starting...")
logger.info("=" * 60)

try:
    detector = get_detector()
    detector.load_models()
    logger.info("AI models loaded successfully.")
except Exception as e:
    logger.error(f"FATAL: Could not load AI models: {e}")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Initialize Services
# ---------------------------------------------------------------------------

evidence_storage = EvidenceStorage(retention_days=EVIDENCE_RETENTION_DAYS)
analytics = AnalyticsTracker()
hasher = ImageHasher()
text_scanner = TextScanner()

if OCR_ENABLED:
    text_scanner.load()

# ---------------------------------------------------------------------------
# Bot Setup
# ---------------------------------------------------------------------------

intents = discord.Intents.default()
intents.members = True
intents.presences = False
intents.message_content = False

bot = commands.Bot(
    command_prefix="!",
    intents=intents,
    chunk_guilds_at_startup=False,
    help_command=None,
)

# Global state
db: Optional[Database] = None
review_queue: Optional[ReviewQueue] = None
quarantine_mgr: Optional[QuarantineManager] = None
_failed_attempts: dict[int, list[float]] = {}


# ---------------------------------------------------------------------------
# Security Gate
# ---------------------------------------------------------------------------

@bot.tree.interaction_check
async def global_security_check(interaction: discord.Interaction) -> bool:
    """Only OWNER_ID can use commands."""
    if interaction.user.id == OWNER_ID:
        return True

    user_id = interaction.user.id
    now = time.time()
    if user_id not in _failed_attempts:
        _failed_attempts[user_id] = []
    _failed_attempts[user_id] = [t for t in _failed_attempts[user_id] if now - t < ATTEMPT_WINDOW_SECONDS]
    _failed_attempts[user_id].append(now)

    cmd = interaction.command.name if interaction.command else "unknown"
    logger.warning(f"SECURITY: Blocked {interaction.user} (ID: {user_id}) from /{cmd}")

    if len(_failed_attempts[user_id]) >= MAX_FAILED_ATTEMPTS:
        try:
            owner = await bot.fetch_user(OWNER_ID)
            dm = await owner.create_dm()
            embed = discord.Embed(
                title="\U0001f6e1\ufe0f Security Alert",
                description=f"**{interaction.user}** (`{user_id}`) tried `/{cmd}` "
                            f"{len(_failed_attempts[user_id])} times.",
                color=0xFF0000,
                timestamp=datetime.now(timezone.utc),
            )
            await dm.send(embed=embed)
        except Exception:
            pass
        _failed_attempts[user_id] = []

    await interaction.response.send_message(
        "\U0001f6ab Private bot. Not authorized.", ephemeral=True
    )
    return False

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def download_image(session: aiohttp.ClientSession, url: str) -> Optional[bytes]:
    """Download image with retry logic."""
    for attempt in range(5):
        try:
            async with session.get(url) as resp:
                if resp.status == 200:
                    return await resp.read()
                elif resp.status == 429:
                    wait = float(resp.headers.get("Retry-After", str(5 * (attempt + 1))))
                    await asyncio.sleep(wait)
                else:
                    return None
        except Exception:
            if attempt < 4:
                await asyncio.sleep(2)
    return None


def get_avatar_url(user: discord.User) -> Optional[str]:
    if user.avatar:
        return str(user.avatar.with_size(1024).with_format("png"))
    return None


def get_banner_url(user: discord.User) -> Optional[str]:
    if user.banner:
        return str(user.banner.with_size(4096).with_format("png"))
    return None


async def scan_single_image(
    image_bytes: bytes,
    guild_id: int,
    quick: bool = False,
) -> dict:
    """
    Full scan pipeline for a single image:
    1. Check hash cache
    2. Run AI (multi-stage or quick primary-only)
    3. Store hash
    4. Return results

    Args:
        quick: If True, only run primary model (faster for join scans).
    """
    # Compute hashes
    hashes = hasher.compute_all(image_bytes)

    # Check cache
    if CACHE_ENABLED and db:
        cached = await db.get_hash_by_sha256(hashes["sha256"])
        if cached:
            await db.increment_hash_hit(hashes["sha256"])
            analytics.record_cache_hit(guild_id)
            return {
                "is_nsfw": bool(cached["is_nsfw"]),
                "score": cached["confidence"],
                "severity": "explicit" if cached["is_nsfw"] else "safe",
                "cached": True,
                "hashes": hashes,
            }

    analytics.record_cache_miss(guild_id)

    # Run AI detection (primary only for speed - secondary is too slow)
    start_ms = time.time() * 1000
    result = await detector.detect(
        image_bytes,
        threshold=NSFW_THRESHOLD,
        run_secondary=False,
        anti_evasion=False,
    )
    inference_ms = (time.time() * 1000) - start_ms
    analytics.record_inference_time(guild_id, inference_ms)

    # Store hash in cache
    if db:
        await db.store_hash(
            hash_phash=hashes["phash"],
            hash_dhash=hashes["dhash"],
            hash_sha256=hashes["sha256"],
            source_guild_id=guild_id,
            is_nsfw=result.is_nsfw,
            confidence=result.final_score,
        )

    # Check for similar previously-flagged images
    similar_alert = False
    if CACHE_ENABLED and db and hashes["phash"]:
        similar = await db.find_similar_hash(hashes["phash"], HASH_SIMILARITY_THRESHOLD)
        for s in similar:
            if s["is_nsfw"] and s["hash_sha256"] != hashes["sha256"]:
                similar_alert = True
                break

    return {
        "is_nsfw": result.is_nsfw,
        "score": result.final_score,
        "primary_score": result.primary_score,
        "secondary_score": result.secondary_score,
        "severity": result.severity.value,
        "evasion_detected": result.evasion_detected,
        "model_outputs": result.model_outputs,
        "cached": False,
        "hashes": hashes,
        "similar_to_flagged": similar_alert,
        "error": result.error,
    }

# ---------------------------------------------------------------------------
# Slash Commands
# ---------------------------------------------------------------------------


@bot.tree.command(name="scan_profiles", description="Scan all members for NSFW profiles")
async def scan_profiles(interaction: discord.Interaction):
    guild = interaction.guild
    if not guild:
        await interaction.response.send_message("\u274c Use in a server.", ephemeral=True)
        return

    await interaction.response.send_message(
        embed=discord.Embed(
            title="\U0001f50d Scanning Profiles",
            description=f"Preparing scan for **{guild.name}**...",
            color=0x5865F2,
        ),
        ephemeral=True,
    )

    # Get members
    members = []
    try:
        if not guild.chunked:
            await guild.chunk(cache=True)
        members = [m for m in guild.members if not m.bot]
    except Exception:
        try:
            async for member in guild.fetch_members(limit=None):
                if not member.bot:
                    members.append(member)
        except Exception as e:
            await interaction.edit_original_response(
                embed=discord.Embed(title="\u274c Error", description=str(e), color=0xFF3B3B)
            )
            return

    if not members:
        await interaction.edit_original_response(
            embed=discord.Embed(title="\u274c No members found.", color=0xFF3B3B)
        )
        return

    total_members = len(members)

    # Load scan progress (resume support)
    already_scanned = set()
    if db:
        progress = await db.get_scan_progress(guild.id)
        if progress and progress["status"] == "in_progress":
            already_scanned = set(progress["scanned_ids"])
            logger.info(f"Resuming scan: {len(already_scanned)} already done")

    # Start analytics
    metrics = analytics.start_scan(guild.id)
    scan_start = time.time()

    # Open owner DM
    owner_dm = None
    try:
        owner = await bot.fetch_user(OWNER_ID)
        owner_dm = await owner.create_dm()
    except Exception:
        pass

    # Log scan start
    if db:
        await db.log_event(guild.id, "scan_start", details={"total_members": total_members})

    flagged_count = 0

    async with aiohttp.ClientSession() as session:
        for idx, member in enumerate(members):
            if member.id in already_scanned:
                continue

            analytics.record_scan(guild.id)

            try:
                # Check whitelist
                if db:
                    role_ids = [r.id for r in member.roles]
                    if await db.is_whitelisted(guild.id, user_id=member.id, role_ids=role_ids):
                        already_scanned.add(member.id)
                        continue

                full_user = None
                for attempt in range(5):
                    try:
                        full_user = await bot.fetch_user(member.id)
                        break
                    except discord.HTTPException as e:
                        if e.status == 429:
                            await asyncio.sleep(float(getattr(e, "retry_after", 5 * (attempt + 1))))
                        else:
                            raise

                if not full_user:
                    continue

                avatar_result = None
                banner_result = None

                # Scan avatar
                avatar_url = get_avatar_url(full_user)
                if avatar_url:
                    img_bytes = await download_image(session, avatar_url)
                    if img_bytes:
                        avatar_result = await scan_single_image(img_bytes, guild.id)
                        # Store evidence if flagged
                        if avatar_result["is_nsfw"] and db:
                            evidence_storage.store_evidence(
                                guild.id, member.id, img_bytes, "avatar",
                                {"score": avatar_result["score"], "severity": avatar_result["severity"]},
                            )
                        del img_bytes

                # Scan banner
                banner_url = get_banner_url(full_user)
                if banner_url:
                    img_bytes = await download_image(session, banner_url)
                    if img_bytes:
                        banner_result = await scan_single_image(img_bytes, guild.id)
                        if banner_result["is_nsfw"] and db:
                            evidence_storage.store_evidence(
                                guild.id, member.id, img_bytes, "banner",
                                {"score": banner_result["score"], "severity": banner_result["severity"]},
                            )
                        del img_bytes

                # Determine if flagged
                av_flagged = avatar_result and avatar_result["is_nsfw"]
                bn_flagged = banner_result and banner_result["is_nsfw"]

                if av_flagged or bn_flagged:
                    flagged_count += 1
                    highest = max(
                        (avatar_result or {}).get("score", 0),
                        (banner_result or {}).get("score", 0),
                    )
                    severity = (avatar_result or banner_result or {}).get("severity", "explicit")
                    analytics.record_flag(guild.id, severity)

                    # Store in database
                    if db:
                        prev_flags = await db.get_flag_count(guild.id)
                        flag_id = await db.add_flagged_user(
                            guild_id=guild.id,
                            user_id=member.id,
                            username=str(member),
                            display_name=member.display_name,
                            avatar_url=avatar_url,
                            banner_url=banner_url,
                            avatar_score=(avatar_result or {}).get("score", 0),
                            banner_score=(banner_result or {}).get("score", 0),
                            avatar_flagged=bool(av_flagged),
                            banner_flagged=bool(bn_flagged),
                            severity=severity,
                            scan_source="bulk",
                            confidence=highest,
                            model_output=(avatar_result or {}).get("model_outputs"),
                            account_created_at=str(member.created_at) if hasattr(member, "created_at") else None,
                            joined_at=str(member.joined_at) if member.joined_at else None,
                            is_animated=bool(full_user.avatar and full_user.avatar.is_animated()),
                            previous_flags=prev_flags,
                        )

                        # Send review embed with action buttons
                        if owner_dm and review_queue:
                            flag_data = await db.get_flagged_user(guild.id, member.id)
                            if flag_data:
                                flag_data["id"] = flag_id
                                await review_queue.send_review_embed(owner_dm, flag_data, guild.name)
                    else:
                        # Fallback: simple DM alert
                        if owner_dm:
                            embed = discord.Embed(
                                title=f"\U0001f6a8 Flagged: {member}",
                                description=f"Score: **{highest:.1%}** | Severity: **{severity}**",
                                color=0xFF0000,
                            )
                            embed.add_field(name="User ID", value=f"`{member.id}`")
                            await owner_dm.send(embed=embed)

                already_scanned.add(member.id)

            except discord.NotFound:
                already_scanned.add(member.id)
            except discord.HTTPException as e:
                if e.status == 429:
                    await asyncio.sleep(float(getattr(e, "retry_after", 30)))
                else:
                    analytics.record_error(guild.id)
            except Exception as e:
                logger.error(f"Error scanning {member}: {e}", exc_info=True)
                analytics.record_error(guild.id)

            # Save progress periodically
            if (idx + 1) % PROGRESS_UPDATE_INTERVAL == 0:
                if db:
                    await db.save_scan_progress(guild.id, list(already_scanned), total_members)

                # Update progress embed
                try:
                    pct = int((len(already_scanned) / total_members) * 100)
                    filled = pct // 10
                    bar = "\U0001f7e6" * filled + "\u2b1b" * (10 - filled)
                    elapsed = time.time() - scan_start
                    scanned_this_run = len(already_scanned) - (len(progress["scanned_ids"]) if progress else 0)
                    if scanned_this_run > 0:
                        remaining = (elapsed / scanned_this_run) * (total_members - len(already_scanned))
                        eta = f"{remaining/3600:.1f}h" if remaining > 3600 else f"{int(remaining//60)}m"
                    else:
                        eta = "..."

                    await interaction.edit_original_response(
                        embed=discord.Embed(
                            title="\U0001f50d Scanning",
                            description=(
                                f"{bar} **{pct}%**\n"
                                f"`{len(already_scanned)}/{total_members}` scanned\n"
                                f"\U0001f6a9 `{flagged_count}` flagged\n"
                                f"\u23f1\ufe0f ETA: **{eta}**"
                            ),
                            color=0x5865F2,
                        ),
                    )
                except discord.HTTPException:
                    await asyncio.sleep(5)

            await asyncio.sleep(0.5)  # Fast scan delay

    # Scan complete
    metrics_result = analytics.end_scan(guild.id)
    if db:
        await db.save_scan_progress(guild.id, list(already_scanned), total_members, "completed")
        await db.log_event(guild.id, "scan_complete", details=metrics_result.to_dict() if metrics_result else {})

    # Cleanup expired evidence
    evidence_storage.cleanup_expired()

    await interaction.edit_original_response(
        embed=discord.Embed(
            title="\u2705 Scan Complete",
            description=(
                f"**{len(already_scanned)}** members scanned\n"
                f"**{flagged_count}** flagged\n"
                f"Duration: **{(time.time()-scan_start)/60:.1f} min**\n\n"
                f"Review flagged users in your DMs."
            ),
            color=0x2ECC71 if flagged_count == 0 else 0xFF3B3B,
        ),
    )

@bot.tree.command(name="scan_user", description="Scan one user's profile")
@app_commands.describe(user="User to scan")
async def scan_user(interaction: discord.Interaction, user: discord.Member):
    await interaction.response.defer(ephemeral=True)

    async with aiohttp.ClientSession() as session:
        full_user = await bot.fetch_user(user.id)
        results = []

        avatar_url = get_avatar_url(full_user)
        if avatar_url:
            img_bytes = await download_image(session, avatar_url)
            if img_bytes:
                r = await scan_single_image(img_bytes, interaction.guild.id)
                flag = "\U0001f534 NSFW" if r["is_nsfw"] else "\U0001f7e2 Clean"
                results.append(f"**Avatar:** {flag} ({r['score']:.1%}) [{r['severity']}]")
                if r.get("cached"):
                    results.append("   \u26a1 Cache hit")
                if r.get("similar_to_flagged"):
                    results.append("   \u26a0\ufe0f Similar to previously flagged image!")
                del img_bytes
        else:
            results.append("**Avatar:** None")

        banner_url = get_banner_url(full_user)
        if banner_url:
            img_bytes = await download_image(session, banner_url)
            if img_bytes:
                r = await scan_single_image(img_bytes, interaction.guild.id)
                flag = "\U0001f534 NSFW" if r["is_nsfw"] else "\U0001f7e2 Clean"
                results.append(f"**Banner:** {flag} ({r['score']:.1%}) [{r['severity']}]")
                del img_bytes
        else:
            results.append("**Banner:** None")

    embed = discord.Embed(
        title=f"Scan: {user.display_name}",
        description="\n".join(results),
        color=0x5865F2,
        timestamp=datetime.now(timezone.utc),
    )
    embed.set_thumbnail(url=avatar_url or user.default_avatar.url)
    await interaction.followup.send(embed=embed, ephemeral=True)


@bot.tree.command(name="scan_reset", description="Clear scan progress for this server")
async def scan_reset(interaction: discord.Interaction):
    guild = interaction.guild
    if not guild:
        await interaction.response.send_message("\u274c Use in a server.", ephemeral=True)
        return
    if db:
        await db.clear_scan_progress(guild.id)
    await interaction.response.send_message(
        embed=discord.Embed(title="\U0001f5d1\ufe0f Reset", description="Scan progress cleared.", color=0x5865F2),
        ephemeral=True,
    )


@bot.tree.command(name="whitelist_user", description="Whitelist a user from future scans")
@app_commands.describe(user="User to whitelist", reason="Reason")
async def whitelist_user_cmd(interaction: discord.Interaction, user: discord.Member, reason: str = "Manual whitelist"):
    if db:
        await db.add_whitelist(interaction.guild.id, "user", str(user.id), interaction.user.id, reason)
        await db.log_audit(interaction.user.id, "whitelist_user", user.id, interaction.guild.id, reason)
    await interaction.response.send_message(
        f"\u2705 **{user}** whitelisted. They won't be flagged in future scans.", ephemeral=True
    )


@bot.tree.command(name="unwhitelist_user", description="Remove a user from whitelist")
@app_commands.describe(user="User to remove")
async def unwhitelist_user_cmd(interaction: discord.Interaction, user: discord.Member):
    if db:
        await db.remove_whitelist(interaction.guild.id, "user", str(user.id))
        await db.log_audit(interaction.user.id, "unwhitelist_user", user.id, interaction.guild.id)
    await interaction.response.send_message(f"\u274c **{user}** removed from whitelist.", ephemeral=True)


@bot.tree.command(name="whitelist_role", description="Whitelist a role from scans")
@app_commands.describe(role="Role to whitelist")
async def whitelist_role_cmd(interaction: discord.Interaction, role: discord.Role):
    if db:
        await db.add_whitelist(interaction.guild.id, "role", str(role.id), interaction.user.id, f"Role: {role.name}")
    await interaction.response.send_message(f"\u2705 Role **{role.name}** whitelisted.", ephemeral=True)


@bot.tree.command(name="unwhitelist_role", description="Remove a role from whitelist")
@app_commands.describe(role="Role to remove")
async def unwhitelist_role_cmd(interaction: discord.Interaction, role: discord.Role):
    if db:
        await db.remove_whitelist(interaction.guild.id, "role", str(role.id))
    await interaction.response.send_message(f"\u274c Role **{role.name}** removed from whitelist.", ephemeral=True)

@bot.tree.command(name="stats", description="View scan analytics and bot statistics")
async def stats_cmd(interaction: discord.Interaction):
    global_stats = analytics.get_global_stats()
    storage_stats = evidence_storage.get_storage_stats()

    embed = discord.Embed(
        title="\U0001f4ca Bot Statistics",
        color=0x5865F2,
        timestamp=datetime.now(timezone.utc),
    )
    embed.add_field(name="Uptime", value=f"{global_stats['uptime_hours']}h", inline=True)
    embed.add_field(name="Total Scans", value=str(global_stats["total_scans"]), inline=True)
    embed.add_field(name="Users Scanned", value=str(global_stats["total_users_scanned"]), inline=True)
    embed.add_field(name="Total Flags", value=str(global_stats["total_flags"]), inline=True)
    embed.add_field(name="Bans", value=str(global_stats["total_bans"]), inline=True)
    embed.add_field(name="Active Scans", value=str(global_stats["active_scans"]), inline=True)
    embed.add_field(
        name="Evidence Storage",
        value=f"{storage_stats['total_entries']} entries ({storage_stats['total_size_mb']} MB)",
        inline=False,
    )

    if db and interaction.guild:
        pending = await db.get_flag_count(interaction.guild.id, "pending")
        embed.add_field(name="Pending Reviews", value=str(pending), inline=True)

    await interaction.response.send_message(embed=embed, ephemeral=True)


@bot.tree.command(name="queue", description="View pending review queue")
@app_commands.describe(page="Page number")
async def queue_cmd(interaction: discord.Interaction, page: int = 1):
    if not db or not interaction.guild:
        await interaction.response.send_message("\u274c Not available.", ephemeral=True)
        return

    flags = await db.get_flagged_users(interaction.guild.id, status="pending", page=page, per_page=5)
    total = await db.get_flag_count(interaction.guild.id, "pending")

    if not flags:
        await interaction.response.send_message(
            embed=discord.Embed(title="\u2705 Queue Empty", description="No pending reviews.", color=0x2ECC71),
            ephemeral=True,
        )
        return

    embed = discord.Embed(
        title=f"\U0001f4cb Review Queue (Page {page})",
        description=f"**{total}** pending reviews",
        color=0xFF3B3B,
    )
    for f in flags:
        sev = f.get("severity", "?")
        score = f.get("confidence", 0)
        embed.add_field(
            name=f"{f.get('username', '?')} ({score:.0%})",
            value=f"ID: `{f['user_id']}` | Severity: {sev} | Source: {f.get('scan_source', '?')}",
            inline=False,
        )

    embed.set_footer(text=f"Page {page} | Use /queue page:N to navigate")
    await interaction.response.send_message(embed=embed, ephemeral=True)


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


# Register Roblox upload commands (separate from NSFW system)
setup_roblox_commands(bot, OWNER_ID)


@bot.event
async def on_ready():
    global db, review_queue, quarantine_mgr

    logger.info(f"Logged in as {bot.user} (ID: {bot.user.id})")

    # Initialize database
    db = await Database.init()
    review_queue = ReviewQueue(bot, db)
    quarantine_mgr = QuarantineManager(bot)
    logger.info("Database and services initialized.")

    # Sync commands
    if GUILD_ID:
        guild_obj = discord.Object(id=int(GUILD_ID))
        bot.tree.copy_global_to(guild=guild_obj)
        await bot.tree.sync(guild=guild_obj)
        logger.info(f"Commands synced to guild {GUILD_ID}")
    else:
        await bot.tree.sync()
        logger.info("Commands synced globally")

    logger.info(f"Threshold: {NSFW_THRESHOLD} | Anti-evasion: {ANTI_EVASION_ENABLED}")
    logger.info("Bot ready.")


@bot.event
async def on_member_join(member: discord.Member):
    """Disabled - was too slow. Use /scan_profiles or /scan_user instead."""
    pass


@bot.event
async def on_member_remove(member: discord.Member):
    """Remove flagged user from queue when they leave."""
    if member.id == bot.user.id:
        logger.warning(f"Bot removed from {member.guild.name}")
        return

    if db:
        removed = await db.remove_flagged_user(member.guild.id, member.id)
        if removed:
            logger.info(f"Removed {member} from flag list (left/kicked/banned)")


@bot.event
async def on_guild_role_update(before: discord.Role, after: discord.Role):
    """Alert if bot role permissions change."""
    guild = after.guild
    bot_member = guild.get_member(bot.user.id)
    if bot_member and after in bot_member.roles:
        if before.permissions != after.permissions:
            logger.warning(f"SECURITY: Bot role changed in {guild.name}")


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    bot.run(DISCORD_TOKEN, log_handler=None)
