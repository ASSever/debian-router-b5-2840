import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { lookupBatch } from "./reservationBatch";
import ReservationsProvider from "./ReservationsProvider";
import DeviceReservationForm from "./DeviceReservationForm";
import DHCPReservationsPanel from "./DHCPReservationsPanel";
import { NetworkTransactionContext } from "./networkTransaction";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const zone = "lan0";
const mac = "02:00:00:00:00:01";
const other = "02:00:00:00:00:02";
const ip = "192.0.2.100";
const saved = "192.0.2.9";
type Entry = { mac: string; address: string };
const list = (entries: Entry[] = [], active = zone) =>
  Response.json({ managed: true, zone: active, entries });
const done = () => new Response(null, { status: 204 });
const card = () =>
  within(screen.getByRole("region", { name: "Device DHCP reservation" }));
const table = () =>
  within(screen.getByRole("region", { name: "DHCP reservations" }));
function views(selected = zone, session = 1) {
  return (
    <ReservationsProvider key={session}>
      <DeviceReservationForm
        key={selected}
        zone={selected}
        mac={mac}
        observedAddresses={[ip]}
      />
      <DHCPReservationsPanel />
    </ReservationsProvider>
  );
}
function enter(input: HTMLElement, value: string) {
  fireEvent.change(input, { target: { value } });
}
it("waits for the write before reading the new LAN zone", async () => {
  const write = delayed();
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(list())
    .mockReturnValueOnce(write.promise)
    .mockResolvedValueOnce(list([], "lan1"));
  vi.stubGlobal("fetch", request);
  const withRole = (switched: boolean) => (
    <NetworkTransactionContext.Provider
      value={{
        active: false,
        blocked: false,
        refresh: () => {},
        clock: {
          current: true,
          seconds: 0,
          canAct: () => false,
          transaction: switched
            ? {
                id: "b".repeat(32),
                kind: "roles",
                stage: "confirmed",
                deadline: "2026-01-01T00:00:00Z",
              }
            : null,
        },
      }}
    >
      {views()}
    </NetworkTransactionContext.Provider>
  );
  const view = render(withRole(false));
  await screen.findByText("No reservations.");
  await create();
  view.rerender(withRole(true));
  expect(request.mock.calls[1][1]?.signal?.aborted).toBe(false);
  expect(request).toHaveBeenCalledTimes(2);
  expect(
    table().getByRole("button", { name: "Add reservation" }),
  ).toBeDisabled();
  await act(async () => write.resolve(done()));
  await card().findByText(/outside the active LAN zone/);
  expect(table().getByRole("alert")).toHaveTextContent("reservation changed");
  expect(request.mock.calls.map(([, init]) => init?.method)).toEqual([
    "GET",
    "POST",
    "GET",
  ]);
});
async function create() {
  fireEvent.click(
    await card().findByRole("button", { name: "Add reservation" }),
  );
  enter(card().getByLabelText("Reserved IPv4 address"), saved);
  fireEvent.click(card().getByRole("button", { name: "Save reservation" }));
}
it("synchronizes both editors without reloading or replacing the current lease", async () => {
  let entries: Entry[] = [];
  const methods: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof fetch>(async (_, init) => {
      if (init?.method === "GET") return list(entries);
      const body = JSON.parse(String(init?.body));
      methods.push(init?.method ?? "");
      entries = body.reservation ? [body.reservation] : [];
      return done();
    }),
  );
  render(views());
  await screen.findByText("No reservations.");
  await create();
  await card().findByText("Reservation saved.");
  expect(table().getByRole("button", { name: "Edit " + mac })).toBeEnabled();
  fireEvent.click(table().getByRole("button", { name: "Edit " + mac }));
  enter(table().getByLabelText("Reserved IPv4 address"), "192.0.2.2");
  fireEvent.click(table().getByRole("button", { name: "Save reservation" }));
  await card().findByText(/Reserved IPv4 address · 192\.0\.2\.2/);
  fireEvent.click(card().getByRole("button", { name: "Edit reservation" }));
  expect(card().getByRole("combobox")).toHaveValue(ip);
  fireEvent.click(card().getByRole("button", { name: "Cancel" }));
  fireEvent.click(card().getByRole("button", { name: "Remove reservation" }));
  await table().findByText("No reservations.");
  enter(table().getByLabelText("Client MAC address"), mac);
  enter(table().getByLabelText("Reserved IPv4 address"), saved);
  fireEvent.click(table().getByRole("button", { name: "Add reservation" }));
  await card().findByRole("button", { name: "Edit reservation" });
  fireEvent.click(table().getByRole("button", { name: "Delete " + mac }));
  await waitFor(() =>
    expect(
      card().getByRole("button", { name: "Add reservation" }),
    ).toBeEnabled(),
  );
  expect(methods).toEqual(["POST", "PATCH", "DELETE", "POST", "DELETE"]);
});
function delayed() {
  let resolve!: (r: Response) => void;
  const promise = new Promise<Response>((accept) => {
    resolve = accept;
  });
  return { promise, resolve };
}
function refresh() {
  const button = table().getByRole("button", { name: "Refresh reservations" });
  button.focus();
  fireEvent.click(button);
}
const entry = { mac, address: saved };
const second = { mac: other, address: "192.0.2.3" };

it("keeps a different draft and blocks a draft whose source row changed", async () => {
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(list([second]))
    .mockResolvedValueOnce(done())
    .mockResolvedValueOnce(list([second, entry]))
    .mockResolvedValueOnce(list([entry]));
  vi.stubGlobal("fetch", request);
  render(views());
  fireEvent.click(await screen.findByRole("button", { name: "Edit " + other }));
  enter(table().getByLabelText("Reserved IPv4 address"), "192.0.2.2");
  await create();
  await card().findByText("Reservation saved.");
  expect(table().getByLabelText("Reserved IPv4 address")).toHaveValue(
    "192.0.2.2",
  );
  expect(
    table().getByRole("button", { name: "Save reservation" }),
  ).toBeEnabled();
  refresh();
  await table().findByText(/This draft is out of date/);
  expect(
    table().getByRole("button", { name: "Save reservation" }),
  ).toBeDisabled();
  expect(request).toHaveBeenCalledTimes(4);
});

it("keeps a successful write distinct from a failed read, supersedes the initial GET and never replays POST", async () => {
  const initial = delayed();
  const request = vi
    .fn<typeof fetch>()
    .mockReturnValueOnce(initial.promise)
    .mockResolvedValueOnce(list())
    .mockResolvedValueOnce(done())
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(list([entry]));
  vi.stubGlobal("fetch", request);
  render(views());
  expect(table().getByRole("status")).toHaveTextContent("Loading");
  refresh();
  await screen.findByText("No reservations.");
  await create();
  await card().findByText(/router accepted the change/);
  await act(async () => initial.resolve(list([second])));
  expect(table().getByRole("alert")).toHaveTextContent("could not be verified");
  expect(table().queryByText(/02:00:00:00:00:02/)).toBeNull();
  expect(
    card().getByRole("button", { name: "Add reservation" }),
  ).toBeDisabled();
  expect(
    table().getByRole("button", { name: "Add reservation" }),
  ).toBeDisabled();
  refresh();
  await card().findByText("Reservation saved.");
  expect(
    table().getByRole("button", { name: "Refresh reservations" }),
  ).toHaveFocus();
  expect(table().getAllByRole("button", { name: "Edit " + mac })).toHaveLength(
    1,
  );
  expect(request.mock.calls.map(([, init]) => init?.method)).toEqual([
    "GET",
    "GET",
    "POST",
    "GET",
    "GET",
  ]);
  expect(JSON.parse(String(request.mock.calls[2][1]?.body))).toEqual({
    expected_zone: zone,
    zone,
    observed_address: ip,
    reservation: entry,
  });
});

it("discards a delayed verification read and clears drafts on zone and session changes", async () => {
  const after = delayed();
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(list())
    .mockResolvedValueOnce(done())
    .mockReturnValueOnce(after.promise)
    .mockResolvedValueOnce(list([entry]))
    .mockResolvedValueOnce(list([], "lan1"))
    .mockResolvedValueOnce(list([second]));
  vi.stubGlobal("fetch", request);
  const view = render(views());
  await screen.findByText("No reservations.");
  await create();
  await waitFor(() => expect(request).toHaveBeenCalledTimes(3));
  refresh();
  await card().findByText("Reservation saved.");
  await act(async () => after.resolve(list()));
  expect(
    card().getByRole("button", { name: "Edit reservation" }),
  ).toBeEnabled();
  fireEvent.click(table().getByRole("button", { name: "Edit " + mac }));
  refresh();
  await card().findByText(/outside the active LAN zone/);
  expect(card().queryByRole("button", { name: "Add reservation" })).toBeNull();
  expect(table().getByLabelText("Client MAC address")).toHaveValue("");
  enter(table().getByLabelText("Client MAC address"), mac);
  view.rerender(views(zone, 2));
  await screen.findByRole("button", { name: "Edit " + other });
  expect(table().getByLabelText("Client MAC address")).toHaveValue("");
  expect(card().getByRole("button", { name: "Add reservation" })).toBeEnabled();
});

it("reads the winning edit on conflict before allowing another action", async () => {
  const current = delayed();
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(list([entry]))
    .mockResolvedValueOnce(
      Response.json({ error: "reservation_changed" }, { status: 409 }),
    )
    .mockReturnValueOnce(current.promise);
  vi.stubGlobal("fetch", request);
  render(views());
  fireEvent.click(
    await screen.findByRole("button", { name: "Edit reservation" }),
  );
  fireEvent.click(card().getByRole("button", { name: "Save reservation" }));
  await waitFor(() => expect(request).toHaveBeenCalledTimes(3));
  expect(table().getByRole("button", { name: "Delete " + mac })).toBeDisabled();
  await act(async () => current.resolve(list([{ mac, address: "192.0.2.2" }])));
  expect(table().getByRole("alert")).toHaveTextContent("reservation changed");
  expect(
    card().getByRole("button", { name: "Save reservation" }),
  ).toBeDisabled();
  expect(card().getByLabelText("Reserved IPv4 address")).toHaveValue(saved);
  expect(
    card().getByText(/Reserved IPv4 address · 192\.0\.2\.2/),
  ).toBeVisible();
  expect(request.mock.calls.map(([, init]) => init?.method)).toEqual([
    "GET",
    "PATCH",
    "GET",
  ]);
});
it("never promises success for an unverified write or invalid list", async () => {
  const request = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(list())
    .mockResolvedValueOnce(done())
    .mockResolvedValueOnce(list())
    .mockResolvedValueOnce(list([entry, entry]))
    .mockResolvedValueOnce(list([entry]))
    .mockRejectedValueOnce(new Error("network error"));
  vi.stubGlobal("fetch", request);
  render(views());
  await screen.findByText("No reservations.");
  await create();
  await card().findByText(/reservation changed/);
  expect(
    table().getByRole("button", { name: "Add reservation" }),
  ).toBeDisabled();
  refresh();
  await card().findByText("Could not load DHCP reservations.");
  expect(screen.queryByText("Reservation saved.")).toBeNull();
  refresh();
  fireEvent.click(
    await card().findByRole("button", { name: "Remove reservation" }),
  );
  await table().findByText(/result is unknown/);
  expect(table().getByRole("button", { name: "Delete " + mac })).toBeDisabled();
  expect(request).toHaveBeenCalledTimes(6);
});

it("retains corrected rows on conflict, refreshes the card and verifies a single batch", async () => {
  const draft = { mac, address: saved };
  const foreign = { mac: other, address: "192.0.2.22" };
  let entries: Entry[] = [];
  let checked = 0;
  let applied = 0;
  let id = "";
  const endpoint = "/api/network/lan/reservations";
  const revision = () => String(checked).repeat(64);
  const batch = { expected_zone: zone, mode: "merge", items: [draft] };
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof fetch>(async (url, init) => {
      if (url === endpoint) return list(entries);
      if (url === endpoint + "/preview") {
        const input = JSON.parse(String(init?.body));
        checked++;
        const invalid = checked === 1;
        expect(input).toEqual(
          invalid ? { ...batch, items: [{ mac: "?", address: saved }] } : batch,
        );
        return Response.json(
          {
            valid: !invalid,
            zone,
            id_prefix: "e".repeat(16),
            revision: revision(),
            mode: "merge",
            final: invalid ? null : [draft, ...entries],
            rows: [
              {
                index: 1,
                source: "items",
                ...(invalid
                  ? { error: "invalid_mac", action: "conflict" }
                  : { ...draft, action: "add" }),
              },
              ...entries.map((row) => ({
                ...row,
                source: "existing",
                action: "unchanged",
                before: row.address,
              })),
            ],
          },
          { status: invalid ? 422 : 200 },
        );
      }
      if (url === endpoint + "/batch") {
        applied++;
        const data = JSON.parse(String(init?.body));
        expect(data).toEqual({ id: data.id, revision: revision(), batch });
        if (applied === 1) {
          entries = [foreign];
          return new Response(null, { status: 409 });
        }
        id = data.id;
        entries = [draft, foreign];
        return Response.json({ id, stage: "confirmed" });
      }
      expect(url).toBe(endpoint + "/batch?id=" + id);
      return Response.json({
        id,
        stage: "confirmed",
        changed: true,
        revision: "a".repeat(64),
      });
    }),
  );
  render(views());
  await screen.findByText("No reservations.");
  fireEvent.click(
    screen.getByRole("button", { name: "Edit multiple reservations" }),
  );
  const editor = within(
    screen.getByRole("region", { name: "Edit multiple reservations" }),
  );
  async function press(name: string) {
    fireEvent.click(await editor.findByRole("button", { name }));
  }
  await press("Add row");
  const input = editor.getByLabelText("MAC · row 1");
  enter(input, "?");
  enter(editor.getByLabelText("IPv4 · row 1"), saved);
  await press("Check full list");
  await press("Correct row 1");
  expect(input).toHaveAttribute("aria-invalid", "true");
  enter(input, mac);
  await press("Check full list");
  await press("Apply changes (1)");
  await editor.findByText(/Review the new comparison/);
  expect(input).toHaveValue(mac);
  expect(table().getByRole("button", { name: "Edit " + other })).toBeEnabled();
  expect(applied).toBe(1);
  await press("Apply changes (1)");
  await editor.findByText(/Reservations verified/);
  expect(
    card().getByText(/Reserved IPv4 address · 192\.0\.2\.9/),
  ).toBeVisible();
  expect(table().getByRole("button", { name: "Edit " + mac })).toBeEnabled();
  expect(checked).toBe(3);
  expect(applied).toBe(2);
});

it("rejects known address and canonical MAC clashes before either editor writes", async () => {
  const request = vi.fn<typeof fetch>(async () => list([second]));
  vi.stubGlobal("fetch", request);
  render(views());
  fireEvent.click(
    await card().findByRole("button", { name: "Add reservation" }),
  );
  enter(card().getByLabelText("Reserved IPv4 address"), second.address);
  fireEvent.click(card().getByRole("button", { name: "Save reservation" }));
  expect(request).toHaveBeenCalledTimes(1);
  expect(card().getByRole("alert")).toHaveTextContent("already uses");
  for (const id of [
    other.replaceAll(":", "-"),
    "0200.0000.0002",
    "01:00:00:00:00:01",
  ]) {
    enter(table().getByLabelText("Client MAC address"), id);
    enter(table().getByLabelText("Reserved IPv4 address"), saved);
    fireEvent.click(table().getByRole("button", { name: "Add reservation" }));
    expect(request).toHaveBeenCalledTimes(1);
    expect(table().getByRole("alert")).toHaveTextContent(
      id.startsWith("01:") ? "unicast" : "already uses",
    );
  }
  enter(card().getByLabelText("Reserved IPv4 address"), "192.0.2.001");
  fireEvent.click(card().getByRole("button", { name: "Save reservation" }));
  expect(card().getByRole("alert")).toHaveTextContent("usable IPv4");
  expect(request).toHaveBeenCalledTimes(1);
});

it("only looks up well-formed IDs and never infers a successful write from a partial receipt", async () => {
  const id = "1".repeat(48);
  const signal = new AbortController().signal;
  const receipt = {
    id,
    revision: "b".repeat(64),
    stage: "confirmed",
    changed: true,
  };
  const read = vi.fn(async () => Response.json(receipt));
  for (const bad of [id + "0", id.slice(1), "?id=" + id, "g".repeat(48)]) {
    expect(await lookupBatch(read, bad, signal)).toBe("uncertain");
  }
  expect(read).not.toHaveBeenCalled();
  expect(await lookupBatch(read, id, signal)).toBe("confirmed");
  expect(read).toHaveBeenCalledWith(
    "/api/network/lan/reservations/batch?id=" + id,
    { signal, timeoutMs: 10000 },
  );
  for (const [result, decision] of [
    [{ changed: false }, "unchanged"],
    [{ stage: "applying" }, "pending"],
    [{ stage: "rolled-back" }, "reverted"],
    [{ revision: "bad" }, "uncertain"],
    [{ id: "2".repeat(48) }, "uncertain"],
    [{ changed: undefined }, "uncertain"],
    [{ stage: "unrecognized" }, "uncertain"],
  ] as const) {
    expect(
      await lookupBatch(
        async () => Response.json({ ...receipt, ...result }),
        id,
        signal,
      ),
    ).toBe(decision);
  }
  for (const status of [404, 500]) {
    expect(
      await lookupBatch(async () => new Response(null, { status }), id, signal),
    ).toBe(status === 404 ? "absent" : "uncertain");
  }
});

it("does not move the cursor out of the filter on the next frame after import", async () => {
  const item = { mac, address: saved };
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof fetch>(async (url) =>
      String(url).endsWith("/import")
        ? Response.json({ items: [item] })
        : list(),
    ),
  );
  render(views());
  await screen.findByText("No reservations.");
  fireEvent.click(
    screen.getByRole("button", { name: "Edit multiple reservations" }),
  );
  const editor = within(
    screen.getByRole("region", { name: "Edit multiple reservations" }),
  );
  const frames: FrameRequestCallback[] = [];
  vi.stubGlobal("requestAnimationFrame", (fn: FrameRequestCallback) =>
    frames.push(fn),
  );
  enter(
    editor.getByLabelText("Paste a reservation list"),
    JSON.stringify({ items: [item] }),
  );
  fireEvent.click(editor.getByRole("button", { name: "Import pasted rows" }));
  const imported = await editor.findByLabelText("MAC · row 1");
  const filter = editor.getByLabelText("Filter addresses");
  filter.focus();
  act(() => {
    for (const frame of frames.splice(0)) frame(performance.now());
  });
  expect(filter).toHaveFocus();
  expect(imported).toHaveValue(mac);
  expect(editor.getByLabelText("IPv4 · row 1")).toHaveValue(saved);
});
