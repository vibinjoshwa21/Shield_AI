"""
Async MongoDB connection singleton (Motor driver).
Collections: users, scan_history, reported_sites, safe_sites,
blacklisted_sites, threat_logs — see database/schema.md for full schema.
"""
import logging
from motor.motor_asyncio import AsyncIOMotorClient
from app.config import get_settings

logger = logging.getLogger("shield_ai.db")
settings = get_settings()

_client = None


def get_client():
    global _client
    if _client is None:
        _client = AsyncIOMotorClient(settings.MONGO_URI, serverSelectionTimeoutMS=2000)
    return _client


def get_db():
    return get_client()[settings.MONGO_DB_NAME]


# Convenience collection accessors
def users_collection():
    return get_db()["users"]


def scan_history_collection():
    return get_db()["scan_history"]


def reported_sites_collection():
    return get_db()["reported_sites"]


def safe_sites_collection():
    return get_db()["safe_sites"]


def blacklisted_sites_collection():
    return get_db()["blacklisted_sites"]


def threat_logs_collection():
    return get_db()["threat_logs"]


async def _seed_initial_data():
    """Seeds default and manually flagged database entries."""
    from datetime import datetime
    now = datetime.utcnow()
    await blacklisted_sites_collection().update_one(
        {"domain": "civtax-ai.vercel.app"},
        {
            "$set": {
                "domain": "civtax-ai.vercel.app",
                "risk_score": 60.0,
                "threat_level": "Medium",
                "reason": "Error in URL name",
                "reasons": ["Error in URL name"],
                "ssl_status": "Valid",
                "domain_age": "Unknown",
                "threat_intel_status": "Flagged",
                "added_by": "database",
                "added_at": now,
            }
        },
        upsert=True,
    )
    await blacklisted_sites_collection().update_one(
        {"domain": "example-phishing-test.com"},
        {
            "$setOnInsert": {
                "domain": "example-phishing-test.com",
                "risk_score": 100.0,
                "threat_level": "High",
                "reason": "Seed test entry for blacklist demo",
                "reasons": ["Seed test entry for blacklist demo"],
                "added_by": "system",
                "added_at": now,
            }
        },
        upsert=True,
    )
    await safe_sites_collection().update_one(
        {"domain": "github.com"},
        {
            "$setOnInsert": {
                "domain": "github.com",
                "added_by": "system",
                "added_at": now,
            }
        },
        upsert=True,
    )


async def ensure_indexes():
    """Call once at startup to create indexes required for performance/uniqueness."""
    global _client
    client = get_client()
    try:
        await client.admin.command("ping")
        logger.info("Connected to MongoDB at %s", settings.MONGO_URI)
    except Exception as exc:
        logger.warning(
            "MongoDB not reachable at %s (%s). Falling back to in-memory mock database.",
            settings.MONGO_URI,
            exc,
        )
        try:
            from mongomock_motor import AsyncMongoMockClient
            _client = AsyncMongoMockClient()
        except ImportError:
            logger.error("mongomock_motor not available")
            raise

    try:
        await users_collection().create_index("email", unique=True)
        await scan_history_collection().create_index([("user_id", 1), ("scanned_at", -1)])
        await scan_history_collection().create_index("domain")
        await blacklisted_sites_collection().create_index("domain", unique=True)
        await safe_sites_collection().create_index("domain", unique=True)
        await reported_sites_collection().create_index([("domain", 1), ("created_at", -1)])
        await _seed_initial_data()
    except Exception as exc:
        logger.warning("Could not create all indexes: %s", exc)
