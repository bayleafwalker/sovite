"""Exercise tunnel deadlines without depending on provider access or wall time."""
import asyncio
import socket

import pytest

from sovite import coordinator_proxy as proxy


@pytest.mark.parametrize("traffic", ["upload", "download", "idle", "incomplete"])
def test_tunnel_lifetime(monkeypatch, traffic):
    async def probe():
        loop = asyncio.get_running_loop()
        clock, offset = loop.time, 0
        monkeypatch.setattr(loop, "time", lambda: clock() + offset)
        client, downstream = socket.socketpair()
        provider, upstream = socket.socketpair()
        client.setblocking(False)
        provider.setblocking(False)

        async def connect(host):
            assert host == "chatgpt.com"
            return await asyncio.open_connection(sock=upstream)

        monkeypatch.setattr(proxy, "_public_connection", connect)
        with client, provider, upstream, downstream:
            reader, writer = await asyncio.open_connection(sock=downstream)
            task = asyncio.create_task(proxy._relay(reader, writer, {"chatgpt.com"}))
            await loop.sock_sendall(client, b"CONNECT chatgpt.com:443 HTTP/1.1\r\n")
            await asyncio.sleep(0)
            if traffic != "incomplete":
                await loop.sock_sendall(client, b"\r\n")
                assert b"200" in await loop.sock_recv(client, 1024)
            if traffic in ("upload", "download"):
                sender, recipient = (client, provider) if traffic == "upload" else (provider, client)
                for _ in range(3):
                    offset += proxy._TIMEOUT * 0.6
                    await loop.sock_sendall(sender, b"x")
                    assert await loop.sock_recv(recipient, 1) == b"x"
            offset += proxy._TIMEOUT + 1
            await asyncio.wait_for(task, 1)
            assert await loop.sock_recv(client, 1) == b""

    asyncio.run(probe())


def test_provider_connection_cap(tmp_path, monkeypatch):
    async def probe():
        path = tmp_path / "proxy"
        peers = []

        async def connect(host):
            local, peer = socket.socketpair()
            peers.append(peer)
            return await asyncio.open_connection(sock=local)

        monkeypatch.setattr(proxy, "_public_connection", connect)
        clients = []
        try:
            async with proxy.provider_socket(path, {"chatgpt.com"}):
                for _ in range(16):
                    reader, writer = await asyncio.open_unix_connection(path)
                    clients.append(writer)
                    writer.write(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n")
                    assert b"200" in await reader.readuntil(b"\r\n\r\n")
                reader, writer = await asyncio.open_unix_connection(path)
                clients.append(writer)
                assert await asyncio.wait_for(reader.read(1), 1) == b""
        finally:
            for connection in clients + peers:
                connection.close()

    asyncio.run(probe())
