"""One CONNECT relay per development attempt. Also runs inside the private netns."""
import asyncio
import contextlib
import ipaddress
import socket
import sys


_TIMEOUT = 300


async def _pump(reader, writer, idle):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
        idle.reschedule(asyncio.get_running_loop().time() + _TIMEOUT)
    writer.write_eof()


async def _public_connection(host):
    addresses = await asyncio.get_running_loop().getaddrinfo(
        host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
    for _, _, _, _, (address, port) in addresses:
        ip = ipaddress.ip_address(address)
        if ip.is_global and not ip.is_multicast and not ip.is_reserved:
            # Connect to the checked numeric address, never resolve again.
            return await asyncio.open_connection(address, port, family=socket.AF_INET)
    raise ValueError


async def _relay(reader, writer, hosts):
    remote = None
    try:
        # Bound setup even when a client trickles an incomplete CONNECT.
        async with asyncio.timeout(_TIMEOUT):
            if hosts is None:
                upstream, remote = await asyncio.open_unix_connection("/runtime/provider")
            else:
                request = await reader.readuntil(b"\r\n\r\n")
                method, target, version = request.split(b"\r\n", 1)[0].decode("ascii").split()
                if (method != "CONNECT" or version not in ("HTTP/1.0", "HTTP/1.1")
                        or target not in {host + ":443" for host in hosts}):
                    writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    return
                upstream, remote = await _public_connection(target[:-4])
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        # Either direction keeps the tunnel alive during a one-way stream.
        async with asyncio.timeout(_TIMEOUT) as idle, asyncio.TaskGroup() as group:
            group.create_task(_pump(reader, remote, idle))
            group.create_task(_pump(upstream, writer, idle))
    except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ExceptionGroup):
        pass
    finally:
        writer.close()
        if remote:
            remote.close()


@contextlib.asynccontextmanager
async def provider_socket(path, hosts):
    tasks = set()

    def accept(reader, writer):
        if len(tasks) >= 16:
            writer.close()
            return
        task = asyncio.create_task(_relay(reader, writer, hosts))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    async with await asyncio.start_unix_server(accept, path, limit=8192):
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


async def _launch():
    # The CLI expects a TCP proxy. Only this end lives on session loopback.
    server = await asyncio.start_server(lambda r, w: _relay(r, w, None), "127.0.0.1", 18080)
    try:
        child = await asyncio.create_subprocess_exec(*sys.argv[1:])
        return await child.wait()
    finally:
        # wait_closed can wait for descendants' tunnels. Let asyncio.run
        # cancel the remaining relays as soon as the CLI exits.
        server.close()


if __name__ == "__main__":
    sys.exit(asyncio.run(_launch()))
