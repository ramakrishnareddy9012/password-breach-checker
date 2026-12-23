from password_checker.strength import (
    character_pool,
    estimate_entropy,
    evaluate,
    has_sequence,
    is_repetitive,
    load_common_passwords,
)


def test_common_list_loads():
    common = load_common_passwords()
    assert "password" in common
    assert "123456" in common


def test_entropy_grows_with_length():
    assert estimate_entropy("abc") < estimate_entropy("abcdefghij")
    assert estimate_entropy("") == 0.0


def test_character_pool_counts_each_class():
    assert character_pool("abc") == 26
    assert character_pool("abcABC") == 52
    assert character_pool("abcABC1") == 62
    assert character_pool("abcABC1!") == 95


def test_sequence_detection():
    assert has_sequence("abcd1234") == "abcd"
    assert has_sequence("9876") == "6789"
    assert has_sequence("x7#Qz!") is None


def test_repetition_detection():
    assert is_repetitive("aaabbbaaa")
    assert not is_repetitive("aB3!xQ9@z")


def test_common_password_scores_very_low():
    report = evaluate("password")
    assert report.score <= 1
    assert report.label in ("Very weak", "Weak")
    assert any("common" in problem.lower() for problem in report.problems)


def test_checklist_password_is_caught():
    # Passes the old "upper + lower + digit + symbol" rule, still weak.
    report = evaluate("Summer2024!")
    assert report.score <= 2
    assert any("year" in problem.lower() for problem in report.problems)


def test_long_passphrase_scores_high():
    report = evaluate("correct-horse-battery-staple-42")
    assert report.score >= 3
    assert report.label in ("Strong", "Very strong")


def test_short_password_gets_advice():
    report = evaluate("Ab1!")
    assert report.score == 0
    assert report.suggestions


def test_report_is_serialisable():
    payload = evaluate("correct-horse-battery-staple-42").as_dict()
    assert set(payload) == {"length", "entropy_bits", "score", "label", "problems", "suggestions"}
