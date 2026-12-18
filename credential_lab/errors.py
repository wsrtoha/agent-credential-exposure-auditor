"""Refusal codes. A refusal prints one compact JSON object and exits 2."""

ARGUMENTS = "ARGUMENTS"
INPUT_PATH = "INPUT_PATH"
INPUT_SIZE = "INPUT_SIZE"
INPUT_ENCODING = "INPUT_ENCODING"
INPUT_JSON = "INPUT_JSON"
INPUT_SCHEMA = "INPUT_SCHEMA"
INPUT_LIMIT = "INPUT_LIMIT"

ALL_CODES = (
    ARGUMENTS, INPUT_PATH, INPUT_SIZE, INPUT_ENCODING, INPUT_JSON, INPUT_SCHEMA, INPUT_LIMIT,
)


class Refusal(Exception):
    """Raised with one refusal code. The code is the only thing ever reported."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code
