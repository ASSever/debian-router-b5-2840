import { useState } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { DeviceInternetEditor, type DeviceRule } from "./DeviceInternetEditor";

afterEach(cleanup);

it("shows the installed reason and keeps a schedule draft separate", () => {
  function Form() {
    const [rules, setRules] = useState<DeviceRule[]>([
      { zone: "lan", mac: "02:00:00:00:00:01", action: "block" },
    ]);
    const [edited, setEdited] = useState(false);
    return (
      <DeviceInternetEditor
        rules={rules}
        states={[
          { reason: "clock", action: "block", addresses: ["192.0.2.2"] },
        ]}
        zones={["lan", "vlan-10", "wan"]}
        disabled={false}
        edited={edited}
        onChange={(next) => {
          setRules(next);
          setEdited(true);
        }}
      />
    );
  }
  render(<Form />);
  expect(screen.getByRole("status").textContent).toContain(
    "Internet blocked · Clock not synchronized or invalid · 192.0.2.2",
  );
  expect(screen.queryByRole("option", { name: "wan" })).toBeNull();
  fireEvent.click(screen.getByLabelText("Use a weekly schedule"));
  expect(screen.getByRole("status").textContent).toContain("Apply changes");
  expect(screen.getByLabelText("Monday")).toBeChecked();
  fireEvent.click(screen.getByLabelText("Monday"));
  expect(screen.getByLabelText("Monday")).not.toBeChecked();
  fireEvent.change(screen.getByLabelText("If the clock is unreliable"), {
    target: { value: "block" },
  });
  expect(screen.getByLabelText("If the clock is unreliable")).toHaveValue(
    "block",
  );
  fireEvent.click(screen.getByText("Remove device rule"));
  expect(
    screen.getByText("No device restrictions configured."),
  ).toBeInTheDocument();
  fireEvent.click(screen.getByText("Add device rule"));
  expect(screen.getByLabelText("Internet access")).toHaveValue("allow");
});
