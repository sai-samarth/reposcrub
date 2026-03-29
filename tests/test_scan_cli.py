import json

from typer.testing import CliRunner

from reposcrub.cli import app

runner = CliRunner()


def test_scan_directory_text_output(tmp_path):
    secret_key = "OPENAI_" + "API_KEY"
    (tmp_path / ".env").write_text(f"{secret_key}=dummySecretValue123456\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("Contact me at jane@example.com\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 0
    assert "found 2 issue(s)" in result.stdout
    assert secret_key in result.stdout
    assert "jane@example.com" not in result.stdout


def test_scan_json_output(tmp_path):
    secret_key = "PASS" + "WORD"
    sample = tmp_path / "sample.env"
    sample.write_text(f"{secret_key}=dummyPassword123\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(sample), "--format", "json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["stats"]["findings"] == 1
    assert payload["findings"][0]["kind"] == "secret"
    assert payload["findings"][0]["match"] != f"{secret_key}=dummyPassword123"


def test_diff_scan_only_reports_added_lines(tmp_path):
    key_name = "PASS" + "WORD"
    diff_text = "\n".join(
        [
            "diff --git a/app.env b/app.env",
            "--- a/app.env",
            "+" * 3 + " b/app.env",
            "@@ -1,2 +1,2 @@",
            f"-{key_name}=oldPassword123",
            f"+{key_name}=newPassword456",
            " contact=dev@example.com",
            "",
        ]
    )
    diff_file = tmp_path / "sample.diff"
    diff_file.write_text(diff_text, encoding="utf-8")

    result = runner.invoke(app, ["scan", str(diff_file), "--format", "json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["stats"]["findings"] == 1
    assert payload["findings"][0]["path"] == "app.env"
    assert payload["findings"][0]["line"] == 1
    assert payload["findings"][0]["kind"] == "secret"
