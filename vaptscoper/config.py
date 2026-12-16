"""Tool-wide limits and defaults. All analysis is deterministic and offline."""

DEFAULT_DB_PATH = "data/vapt.db"
DEFAULT_HOST = "127.0.0.1"  # development server binds to localhost only
DEFAULT_PORT = 8000

MAX_IMPORT_BYTES = 10 * 1024 * 1024      # per uploaded capture file
MAX_HAR_ENTRIES = 5000
MAX_DOM_NODES = 200_000
MAX_OPENAPI_OPS = 2000
MAX_REF_DEPTH = 50                        # OpenAPI $ref resolution depth
MAX_REF_COUNT = 2000                      # OpenAPI $ref resolution count

CLAIM_STATUSES = ("observed", "documented", "inferred", "unknown")

HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")

# Recognized identifier segment shapes for conservative path normalization.
# Anything else that merely *looks* id-like is flagged for analyst review
# instead of being silently rewritten.
UUID_RE = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
