import pytest

from vulnsieve.difficulty import analyse, classify_advisory, classify_symbol


@pytest.mark.parametrize(
    "text",
    [
        "Calling Reader.Read can panic.",
        "Calling (*Reader).Read can panic.",
        "Calling (Reader).Read can panic.",
        "Calling bufio.(*Reader).Read can panic.",
        "Calling bufio.Reader.Read can panic.",
        "The method (*Reader[T]).Read panics.",
        "See Reader.Read.",
    ],
)
def test_receiver_forms_all_count_as_exact(text):
    assert classify_symbol("Reader.Read", text) == "exact"


def test_db_symbol_in_pointer_form_matches_plain_text():
    # whichever side uses the pointer form, it is the same symbol
    assert classify_symbol("(*Reader).Read", "Reader.Read is broken") == "exact"


def test_whole_word_only():
    assert classify_symbol("Reader.Read", "Reader.ReadAll is broken") == "partial"  # "Reader" alone
    assert classify_symbol("Parse", "ParseQuery is broken") == "absent"
    assert classify_symbol("Parse", "url.Parse is broken") == "exact"
    assert classify_symbol("Read", "MyReadFunc") == "absent"


def test_partial_method_or_type_only():
    assert classify_symbol("Reader.Read", "The Read method can panic.") == "partial"
    assert classify_symbol("Reader.Read", "A Reader can panic.") == "partial"


def test_absent():
    assert classify_symbol("Reader.Read", "Something goes wrong.") == "absent"


def test_case_sensitivity():
    assert classify_symbol("ParseQuery", "parsequery is broken") == "absent"
    assert classify_symbol("ParseQuery", "parsequery is broken", ignore_case=True) == "exact"
    assert classify_symbol("Reader.Read", "(*reader).read", ignore_case=True) == "exact"


def test_init_suffix():
    assert classify_symbol("init#1", "the package init function panics") == "exact"


def test_advisory_levels():
    assert classify_advisory(["Reader.Read", "Parse"], "Reader.Read and Parse")[0] == "easy"
    assert classify_advisory(["Reader.Read", "Parse"], "Reader.Read only")[0] == "mixed"
    assert classify_advisory(["Reader.Read"], "The Read method")[0] == "mixed"
    assert classify_advisory(["Reader.Read", "Parse"], "nothing here")[0] == "hard"
    with pytest.raises(ValueError):
        classify_advisory([], "text")


def test_analyse_on_fixtures(all_records):
    eligible = [r for r in all_records if r["job1_eligible"]]
    out = analyse(eligible)
    assert out["n_advisories"] == len(eligible) == 2  # normal + goos_goarch
    cs = out["case_sensitive"]
    # normal: "(*Reader).Read" + "ParseQuery" both exact -> easy
    # goos_goarch: "filepath.Clean" exact, "Join" absent -> mixed
    assert cs["advisories"] == {"easy": 1, "mixed": 1}
    assert cs["symbols"] == {"exact": 3, "absent": 1}
    assert cs["advisories_with_at_least_one_exact"] == 2
    assert {p["id"]: p["level"] for p in out["per_advisory"]} == {
        "GO-2024-0001": "easy", "GO-2022-0005": "mixed"
    }
