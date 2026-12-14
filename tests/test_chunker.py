import pytest

from promptshield.chunker import chunk_text


def test_empty_and_blank_text_give_no_chunks():
    assert chunk_text("") == []
    assert chunk_text("  \n\n \t ") == []


def test_short_text_gives_one_document_chunk():
    chunks = chunk_text("Hello world.\n")
    assert len(chunks) == 1
    assert chunks[0].kind == "document"
    assert (chunks[0].start, chunks[0].end) == (0, len("Hello world.\n"))


def test_paragraphs_are_chunked_with_correct_offsets():
    text = "First paragraph.\n\nSecond paragraph."
    chunks = chunk_text(text)
    assert [c.kind for c in chunks] == ["document", "paragraph", "paragraph"]
    assert chunks[1].text == "First paragraph."
    assert chunks[2].text == "Second paragraph."
    assert chunks[2].start == 18


def test_offsets_always_point_into_the_original_text():
    samples = [
        "A\r\n\r\nB\r\n\r\nC",
        "  leading space\n\n\n\ntrailing space  ",
        "\u067e\u06c1\u0644\u0627 \u067e\u06cc\u0631\u0627\n\n\u062f\u0648\u0633\u0631\u0627",
        "zero\u200bwidth inside\n\nsecond",
        ("word " * 400) + "\n\n" + ("more " * 300),
    ]
    for text in samples:
        chunks = chunk_text(text, max_chars=200, overlap=20)
        assert chunks
        for c in chunks:
            assert text[c.start:c.end] == c.text


def test_long_paragraph_is_split_into_overlapping_windows():
    text = "x" * 250
    chunks = chunk_text(text, max_chars=100, overlap=20)
    assert [c.kind for c in chunks] == ["document", "window", "window", "window"]
    assert [c.start for c in chunks] == [0, 0, 80, 160]
    assert [c.end for c in chunks] == [250, 100, 180, 250]


def test_windows_never_exceed_max_chars_and_cover_the_paragraph():
    text = "abc " * 300
    chunks = chunk_text(text, max_chars=120, overlap=30)
    windows = [c for c in chunks if c.kind == "window"]
    assert windows
    assert all(len(c.text) <= 120 for c in windows)
    covered = set()
    for c in windows:
        covered.update(range(c.start, c.end))
    assert covered == set(range(0, len(text.strip())))


def test_bad_parameters_raise():
    with pytest.raises(ValueError):
        chunk_text("abc", max_chars=0)
    with pytest.raises(ValueError):
        chunk_text("abc", max_chars=10, overlap=10)
    with pytest.raises(ValueError):
        chunk_text("abc", max_chars=10, overlap=-1)


def test_non_string_raises_type_error():
    with pytest.raises(TypeError):
        chunk_text(None)


def test_document_chunk_covers_a_long_text():
    text = "para one\n\n" + ("long " * 1000)
    chunks = chunk_text(text, max_chars=500, overlap=50)
    assert chunks[0].kind == "document"
    assert (chunks[0].start, chunks[0].end) == (0, len(text))