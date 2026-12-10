"""Test configuration for FortiAnalyzer MCP testing.

Defines the 3 test FortiAnalyzer environments:
- faz-764: FAZ 7.6.4 GA (Production)
- faz-800: FAZ 8.0.0 Beta (AI/Testing)
- faz-748: FAZ 7.4.8 GA (Legacy - not yet running)
"""

import io
import logging
import os
import sys
from contextlib import redirect_stderr
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import TracebackType

from fortianalyzer_mcp.utils.config import Settings
from fortianalyzer_mcp.utils.responses import TRUNCATION_MARK


class FAZEnvironment(Enum):
    """Available FortiAnalyzer test environments."""

    FAZ_764 = "faz-764"  # FAZ 7.6.4 GA
    FAZ_800 = "faz-800"  # FAZ 8.0.0 Beta
    FAZ_748 = "faz-748"  # FAZ 7.4.8 GA (not yet running)


@dataclass
class FAZTestConfig:
    """Configuration for a FortiAnalyzer test environment."""

    name: str
    host: str
    version: str
    api_token: str | None = None
    username: str | None = None
    password: str | None = None
    verify_ssl: bool = False
    timeout: int = 30
    is_available: bool = True
    description: str = ""

    @property
    def has_credentials(self) -> bool:
        """Check if credentials are configured."""
        return bool(self.api_token or (self.username and self.password))


# Test environment configurations
FAZ_ENVIRONMENTS: dict[FAZEnvironment, FAZTestConfig] = {
    FAZEnvironment.FAZ_764: FAZTestConfig(
        name="faz-764",
        host="faz-764.example.com",
        version="7.6.4",
        api_token=os.getenv("FAZ_PROD_764_API_TOKEN"),
        username=os.getenv("FAZ_PROD_764_USERNAME", "admin"),
        password=os.getenv("FAZ_PROD_764_PASSWORD"),
        is_available=True,
        description="FortiAnalyzer 7.6.4 GA - Production",
    ),
    FAZEnvironment.FAZ_800: FAZTestConfig(
        name="faz-800",
        host="faz-800.example.com",
        version="8.0.0",
        api_token=os.getenv("FAZ_PROD_AI_API_TOKEN"),
        username=os.getenv("FAZ_PROD_AI_USERNAME", "admin"),
        password=os.getenv("FAZ_PROD_AI_PASSWORD"),
        is_available=True,
        description="FortiAnalyzer 8.0.0 Beta - AI Testing",
    ),
    FAZEnvironment.FAZ_748: FAZTestConfig(
        name="faz-748",
        host="faz-748.example.com",
        version="7.4.8",
        api_token=os.getenv("FAZ_PROD_748_API_TOKEN"),
        username=os.getenv("FAZ_PROD_748_USERNAME", "admin"),
        password=os.getenv("FAZ_PROD_748_PASSWORD"),
        is_available=False,  # Not yet running
        description="FortiAnalyzer 7.4.8 GA - Legacy (not yet available)",
    ),
}


def get_available_environments() -> list[FAZTestConfig]:
    """Get list of available test environments."""
    return [cfg for cfg in FAZ_ENVIRONMENTS.values() if cfg.is_available]


def get_environment(env: FAZEnvironment) -> FAZTestConfig:
    """Get specific environment configuration."""
    return FAZ_ENVIRONMENTS[env]


def get_default_environment() -> FAZTestConfig:
    """Get the default test environment (7.6.4 GA)."""
    return FAZ_ENVIRONMENTS[FAZEnvironment.FAZ_764]


class TestLogFormatting:
    """Log handlers render appliance-controlled text safely."""

    @staticmethod
    def _record(
        message: str,
        *args: object,
        exc_info: tuple[type[BaseException], BaseException, TracebackType | None] | None = None,
    ) -> logging.LogRecord:
        return logging.LogRecord(
            name="fortianalyzer_mcp.tools.event_tools",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg=message,
            args=args,
            exc_info=exc_info,
        )

    def test_untrusted_text_is_redacted_single_line_and_bounded(self, tmp_path: Path) -> None:
        secret = "example-secret"
        message = (
            f"Appliance error password={secret}\r\n"
            "forged\x85nel\u2028line-separator\u2029paragraph-separator"
            "\x00nul\x1funit-separator\x7fdelete " + ("x" * 17_000)
        )
        log_file = tmp_path / "server.log"
        settings = Settings(
            FORTIANALYZER_HOST="192.0.2.10",
            LOG_FORMAT="%(message)s",
            LOG_FILE=log_file,
            _env_file=None,
        )
        console_stream = io.StringIO()

        with redirect_stderr(console_stream):
            handlers = settings._get_log_handlers()

        try:
            record = self._record(message)
            for handler in handlers:
                handler.handle(record)
                handler.flush()

            rendered_records = [
                console_stream.getvalue().removesuffix("\n"),
                log_file.read_text().removesuffix("\n"),
            ]
            for rendered in rendered_records:
                assert secret not in rendered
                assert rendered.startswith(
                    "Appliance error password=***REDACTED***"
                    r"\r\nforged\x85nel\u2028line-separator\u2029paragraph-separator"
                    r"\x00nul\x1funit-separator\x7fdelete "
                )
                assert all(character.isprintable() for character in rendered)
                assert len(rendered) == 16_384
                assert rendered.endswith(TRUNCATION_MARK)
        finally:
            for handler in handlers:
                handler.close()

    def test_traceback_is_written_as_one_line_with_visible_newlines(self) -> None:
        settings = Settings(
            FORTIANALYZER_HOST="192.0.2.10",
            LOG_FORMAT="%(levelname)s - %(message)s",
            _env_file=None,
        )
        stream = io.StringIO()

        with redirect_stderr(stream):
            handler = settings._get_log_handlers()[0]

        try:
            try:
                raise RuntimeError("password=example-secret\nforged traceback line")
            except RuntimeError:
                exc_info = sys.exc_info()

            handler.handle(self._record("Request failed", exc_info=exc_info))
            handler.flush()

            output = stream.getvalue()
            assert output.count("\n") == 1
            assert "example-secret" not in output
            assert r"\nRuntimeError: password=***REDACTED***\nforged traceback line" in output
        finally:
            handler.close()

    def test_normal_message_formatting_is_unchanged(self) -> None:
        settings = Settings(
            FORTIANALYZER_HOST="192.0.2.10",
            LOG_FORMAT="%(levelname)s - %(message)s",
            _env_file=None,
        )
        stream = io.StringIO()

        with redirect_stderr(stream):
            handler = settings._get_log_handlers()[0]

        try:
            handler.handle(
                self._record("Request to %s completed with status %d", "example.com", 200)
            )
            handler.flush()

            assert stream.getvalue() == "ERROR - Request to example.com completed with status 200\n"
        finally:
            handler.close()

    @staticmethod
    def _console_handler() -> logging.Handler:
        settings = Settings(
            FORTIANALYZER_HOST="192.0.2.10",
            LOG_FORMAT="%(message)s",
            _env_file=None,
        )
        return settings._get_log_handlers()[0]

    def test_a_backslash_is_doubled_so_a_literal_backslash_n_is_not_a_line_break(self) -> None:
        handler = self._console_handler()
        message = "FortiAnalyzer wrote \\n here\nand a real line break there"

        try:
            assert handler.format(self._record(message)) == (
                r"FortiAnalyzer wrote \\n here\nand a real line break there"
            )
        finally:
            handler.close()

    def test_bidi_controls_are_written_as_escapes(self) -> None:
        handler = self._console_handler()
        message = "".join(chr(code) for code in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)))

        try:
            assert handler.format(self._record(message)) == (
                r"\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
            )
        finally:
            handler.close()

    def test_a_reader_gets_the_record_back_by_reading_the_escapes(self) -> None:
        r"""``\\`` is a backslash; any other backslash starts an escape.

        The escapes are Python's string escapes, so the ``unicode_escape``
        codec turns a line of ASCII back into the record.
        """
        handler = self._console_handler()
        message = "a\\nb\\\nc\r\td\x1b[0m\x7f\x85\u2028\u202e\U000e0001\\x41\\u2028\\"

        try:
            rendered = handler.format(self._record(message))

            assert rendered == (
                r"a\\nb\\\nc\r\x09d\x1b[0m\x7f\x85\u2028\u202e\U000e0001\\x41\\u2028\\"
            )
            assert rendered.encode("ascii").decode("unicode_escape") == message
        finally:
            handler.close()

    def test_the_record_is_bounded_after_its_backslashes_are_doubled(self) -> None:
        """The bound counts the escaped line, so a cut can fall inside ``\\\\``."""
        handler = self._console_handler()

        try:
            assert handler.format(self._record("\\" * 8_192)) == "\\" * 16_384
            assert handler.format(self._record("\\" * 8_193)) == (
                "\\" * (16_384 - len(TRUNCATION_MARK)) + TRUNCATION_MARK
            )
        finally:
            handler.close()
