from artex_detect.fingerprint import extract_from_text, observable_delta


def test_extracts_update_check_and_module_path():
    text = '''
    module github.com/Autumn-27/artex
    req.Header.Set("User-Agent", "artex-update-check")
    const assessmentUserAgent = "ARTEX-Assessment/1.0"
    '''
    fps = extract_from_text(
        text,
        repo="BaaRai/ARTEX",
        commit="abc",
        tag="v0.7.2",
        file="server/update_check.go",
        date="2026-12-27T00:00:00Z",
    )
    values = {fp.value for fp in fps}
    assert "artex-update-check" in values
    assert "ARTEX-Assessment/1.0" in values
    assert "github.com/Autumn-27/artex" in values
    assert all(fp.repo == "BaaRai/ARTEX" and fp.commit == "abc" for fp in fps)


def test_observable_delta_reports_added_marker():
    previous = []
    current = [
        {
            "kind": "user_agent",
            "value": "artex-update-check",
            "repo": "BaaRai/ARTEX",
            "file": "server/update_check.go",
            "commit": "abc",
            "confidence": "high",
            "observable": True,
        }
    ]
    delta = observable_delta(previous, current)
    assert delta["defender_impact"] is True
    assert len(delta["added_observable"]) == 1
