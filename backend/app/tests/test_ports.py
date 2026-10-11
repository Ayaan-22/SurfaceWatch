from app.scanner import ports


def test_port_result_records_concrete_ip(monkeypatch) -> None:
    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def settimeout(self, _timeout: float) -> None:
            return None

    monkeypatch.setattr(ports.socket, "create_connection", lambda *_args, **_kwargs: FakeSocket())

    result = ports.check_tcp_port("93.184.216.34", 443, timeout=0.1)

    assert result.status == "open"
    assert result.ip_address == "93.184.216.34"
