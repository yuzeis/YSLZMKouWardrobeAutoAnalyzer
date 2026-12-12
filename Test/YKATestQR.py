from __future__ import annotations

import json
from pathlib import Path

import pytest

import YKAExport
from YKAExport import QR_KIND_C2_BASE64, QRCapacityError, QRMetadata, export_qr


@pytest.fixture
def c2_payload() -> str:
    vectors = Path(__file__).with_name("c2_vectors") / "vectors.json"
    samples = json.loads(vectors.read_text(encoding="utf-8"))["samples"]
    return next(sample["wire_base64"] for sample in samples if sample["id"] == "EX7")


def test_qr_renders_c2(c2_payload: str) -> None:
    image, metadata = export_qr(QR_KIND_C2_BASE64, c2_payload)
    assert image.mode in {"1", "L"}
    assert isinstance(metadata, QRMetadata)
    assert metadata.kind == QR_KIND_C2_BASE64
    assert metadata.error_correction in {"H", "Q", "M", "L"}
    assert metadata.pixels == image.size[0] == image.size[1]
    assert metadata.border == 4
    assert isinstance(metadata.high_density, bool)


@pytest.mark.parametrize("kind", ("原始 JSON", "压缩原始 JSON", "C1 Base64", "C1 Base4096"))
def test_qr_rejects_other_kinds(kind: str, c2_payload: str) -> None:
    with pytest.raises(ValueError, match="不受支持"):
        export_qr(kind, c2_payload)


def test_qr_rejects_raw_json_and_small_quiet_zone(c2_payload: str) -> None:
    with pytest.raises(ValueError):
        export_qr(QR_KIND_C2_BASE64, '[["a",0,0]]')
    with pytest.raises(ValueError, match="静区"):
        export_qr(QR_KIND_C2_BASE64, c2_payload, border=3)


def test_qr_capacity_failure_has_a_stable_exception_type(
    monkeypatch: pytest.MonkeyPatch, c2_payload: str,
) -> None:
    class AlwaysOverflow:
        version = None

        def __init__(self, **_kwargs: object) -> None:
            pass

        def add_data(self, _payload: str) -> None:
            pass

        def make(self, *, fit: bool) -> None:
            assert fit is True
            raise YKAExport.DataOverflowError()

    monkeypatch.setattr(YKAExport.qrcode, "QRCode", AlwaysOverflow)

    with pytest.raises(QRCapacityError, match="容量不足"):
        export_qr(QR_KIND_C2_BASE64, c2_payload)


def test_qr_does_not_relabel_unrelated_value_errors(
    monkeypatch: pytest.MonkeyPatch, c2_payload: str,
) -> None:
    class BrokenQRCode:
        data_list: list[object] = []
        version = None

        def __init__(self, **_kwargs: object) -> None:
            pass

        def add_data(self, _payload: str) -> None:
            pass

        def make(self, *, fit: bool) -> None:
            assert fit is True
            raise ValueError("unrelated QR failure")

    monkeypatch.setattr(YKAExport.qrcode, "QRCode", BrokenQRCode)

    with pytest.raises(ValueError, match="unrelated QR failure"):
        export_qr(QR_KIND_C2_BASE64, c2_payload)


def test_qr_pixels_are_decodable_when_opencv_is_available(c2_payload: str) -> None:
    cv2 = pytest.importorskip("cv2")
    numpy = pytest.importorskip("numpy")
    image, _ = export_qr(QR_KIND_C2_BASE64, c2_payload)
    pixels = numpy.asarray(image.convert("RGB"))[:, :, ::-1]
    decoded, points, _ = cv2.QRCodeDetector().detectAndDecode(pixels)
    assert points is not None
    assert decoded == c2_payload
