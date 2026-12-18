import base64
import json

count = 200

# One request to handover's control socket per SA, all at once: as many `handover move` processes exceed the
# VM's limit on tasks.
mover = """
import asyncio, json, sys

async def move(name):
    reader, writer = await asyncio.open_unix_connection("/run/handover.sock")
    writer.write(json.dumps({"IKE": name, "To": sys.argv[1]}).encode() + b"\\n")
    reply = json.loads(await reader.readline())
    writer.close()
    return name, reply["Error"]

async def main():
    for name, error in await asyncio.gather(*(move(f"load{i}") for i in range(1, int(sys.argv[2]) + 1))):
        if error:
            print(name, error)

asyncio.run(main())
"""

def unsteered():
    # The SPIs of the SAs at vpnk2 that the router does not send there.
    keys = set()
    for raw in vpnk2.succeed(f"{sas} | grep -F load").splitlines():
        keys.update(re.findall(r"(?:initiator-spi|spi-in)=([0-9a-f]+)", raw))
    steered = {
        "".join(byte[2:].zfill(2) for byte in entry["key"]).rstrip("0"): entry["value"][0]
        for entry in json.loads(router.succeed(f"bpftool -j map dump pinned {sas_map}"))
    }
    return [spi for spi in keys if steered.get(spi.rstrip("0")) != "0x66"]

with subtest("connect"):
    loader.wait_for_unit("strongswan-swanctl.service")
    # Ten at a time: 200 swanctl processes at once find no memory for their threads in the VM.
    loader.succeed(
        f"for i in $(seq {count}); do swanctl --initiate --child load$i >/dev/null &"
        " [ $((i % 10)) = 0 ] && wait; done; wait"
    )
    vpnk1.wait_until_succeeds(f"test $({sas} | grep -F load | grep -c state=ESTABLISHED) = {count}", timeout=300)

with subtest("drain"):
    # vpnk1 hands all of them over to vpnk2 at once.
    vpnk1.succeed(f"echo {base64.b64encode(mover.encode()).decode()} | base64 -d > /tmp/mover.py")
    start = time.monotonic()
    failed = vpnk1.succeed(f"python3 /tmp/mover.py '[2001:db8:3::12]:4712' {count}", timeout=900)
    print(f"{count} handovers at once took {time.monotonic() - start:.0f} s")
    assert not failed, f"{len(failed.splitlines())} handovers failed, such as {failed.splitlines()[0]}"
    vpnk2.wait_until_succeeds(f"test $({sas} | grep -F load | grep -c state=ESTABLISHED) = {count}")
    vpnk1.fail(f"{sas} | grep -qF load")
    for vpnk in vpnks:
        vpnk.fail(f"{sas} | grep -q state=PASSIVE")
    for _ in range(60):
        if not unsteered():
            break
        time.sleep(1)
    missing = unsteered()
    assert not missing, f"{len(missing)} SPIs not steered to vpnk2, such as {missing[0]}"

# A source whose commit went unanswered asks the target whether it took the SA: as many at once as were under way.
asker = """
import asyncio, collections, json, sys

async def ask(i):
    reader, writer = await asyncio.open_connection(sys.argv[1], 4712)
    writer.write(json.dumps({"Name": "none", "IKE": [i % 256] * 16, "Ask": True}).encode() + b"\\n")
    reply = json.loads(await reader.readline())
    writer.close()
    return reply["Error"]

async def main():
    for error, n in collections.Counter(await asyncio.gather(*(ask(i) for i in range(int(sys.argv[2]))))).items():
        print(n, error)

asyncio.run(main())
"""

with subtest("asks"):
    # vpnk2 answers each, that it did not take an SA it never had.
    vpnk1.succeed(f"echo {base64.b64encode(asker.encode()).decode()} | base64 -d > /tmp/asker.py")
    answers = vpnk1.succeed(f"python3 /tmp/asker.py 2001:db8:3::12 {count}").strip()
    assert answers == f"{count} did not take the SA", answers
