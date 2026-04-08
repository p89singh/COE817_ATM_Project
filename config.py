HOST = "127.0.0.1"
PORT = 5000

PSK = b"this_is_the_pre_shared_key_123"
AUDIT_KEY = b"ServerAuditEncryptionKeyMustBe32bytes!"

ACCOUNTS_FILE = "accounts.dat"
AUDIT_LOG_FILE = "audit.log"

REPLAY_WINDOW_SECONDS = 30
PBKDF2_ITERATIONS = 200_000
MAX_MESSAGE_SIZE = 1024 * 1024