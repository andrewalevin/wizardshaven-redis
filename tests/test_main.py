from redis.asyncio import Redis
from wizardshaven_redis import ProtegoMaxima, WizardsHavenRedis

async def main():
    redis = Redis.from_url("redis://localhost:6379/0", decode_responses=True)
    protego = ProtegoMaxima(
        encryption_key=b"YOUR_FERNET_KEY",
        hash_key=b"YOUR_PRIVATE_HASH_KEY",
    )
    storage = WizardsHavenRedis(redis, namespace="my-app", protego=protego)

    await storage.save_wizard("wizard-42", name="Merlin", rank="archmage")
    wizard = await storage.get_wizard("wizard-42")

    await storage.add_phoenix_guard("user-123")
    protected = await storage.has_phoenix_guard("user-123")

    await storage.close()