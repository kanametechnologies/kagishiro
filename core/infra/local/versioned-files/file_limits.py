"""Size of one local document or attachment, measured before encryption."""

MAX_PLAINTEXT_BYTES = 100 * 1024 * 1024
ENVELOPE_OVERHEAD_BYTES = 12 + 16  # AES-GCM nonce and tag
MAX_OBJECT_BYTES = MAX_PLAINTEXT_BYTES + ENVELOPE_OVERHEAD_BYTES
