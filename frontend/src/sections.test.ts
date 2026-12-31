import { expect, it } from "vitest";
import { russian } from "./messages";
import {
  acceptsDevice,
  groups,
  pages,
  portClientId,
  portClientLink,
  ruleAnchor,
  sectionAt,
  sections,
} from "./sections";

it("keeps every section address, group and localized title unambiguous", () => {
  expect(new Set(pages.map((page) => page.path)).size).toBe(15);
  expect(new Set(pages.map((page) => page.group))).toEqual(new Set(groups));
  for (const { path, title, group } of pages) {
    expect(sectionAt(path)?.title).toBe(title);
    if (path !== "/") {
      expect(sectionAt(path + "/")?.path).toBe(path);
      expect(sectionAt(path.toUpperCase())).toBeUndefined();
    }
    expect(russian[group]).toBeTruthy();
    if (!["DDNS", "MQTT", "LAN", "VPN"].includes(title))
      expect(russian[title]).toBeTruthy();
  }
  expect(sectionAt("/unknown")).toBeUndefined();
  expect(sectionAt("/lan/unknown")).toBeUndefined();
});

it("limits guest views and client identity to their original destinations", () => {
  const guest = pages.filter((page) => page.guest !== "locked");
  expect(guest.map(({ path, guest }) => [path, guest])).toEqual([
    ["/", "health"],
    ["/internet", "ports"],
    ["/monitoring", "dashboard"],
    ["/services", "dashboard"],
  ]);
  expect(pages.map((page) => page.path).filter(acceptsDevice)).toEqual([
    "/internet",
    "/firewall",
    "/routing",
    "/vpn",
  ]);
  expect(acceptsDevice(undefined)).toBe(false);
});

it("keeps port selection and rule fragments separate from the canonical path", () => {
  for (const id of ["a", "b", "a&other=b"]) {
    const url = new URL(portClientLink(id), "https://router.test");
    expect(sectionAt(url.pathname)?.path).toBe(sections.devices.path);
    expect(portClientId(url.search)).toBe(id);
    expect(url.searchParams.size).toBe(1);
  }
  expect(portClientId("?other=a")).toBe("");
  expect(sectionAt("/routing#" + ruleAnchor("r1"))?.path).toBe("/routing");
});
