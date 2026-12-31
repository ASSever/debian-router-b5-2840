import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { createMemoryRouter, Link, RouterProvider } from "react-router";
import DraftGuard from "./DraftGuard";
import { useUnsaved } from "./drafts";

const { showModal, close } = HTMLDialogElement.prototype;
afterEach(() => {
  cleanup();
  Object.assign(HTMLDialogElement.prototype, { showModal, close });
});

function Editor() {
  useUnsaved(true);
  return (
    <>
      <Link to="/vpn" state={{ deviceRef: "one", panelDialog: "menu" }}>
        Menu
      </Link>
      <Link to="/vpn" state={{ deviceRef: "two" }}>
        Other client
      </Link>
      <Link to="/vpn">General settings</Link>
    </>
  );
}

it("protects the client selection even when the editor URL stays the same", async () => {
  Object.assign(HTMLDialogElement.prototype, {
    showModal(this: HTMLDialogElement) {
      this.open = true;
    },
    close(this: HTMLDialogElement) {
      this.open = false;
    },
  });
  const router = createMemoryRouter(
    [
      {
        path: "/vpn",
        element: (
          <DraftGuard>
            <Editor />
          </DraftGuard>
        ),
      },
    ],
    {
      initialEntries: [{ pathname: "/vpn", state: { deviceRef: "one" } }],
    },
  );
  render(<RouterProvider router={router} />);
  fireEvent.click(screen.getByText("Menu"));
  await waitFor(() =>
    expect(router.state.location.state.panelDialog).toBe("menu"),
  );
  fireEvent.click(screen.getByText("Other client"));
  fireEvent.click(await screen.findByText("Stay on this page"));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(router.state.location.state.deviceRef).toBe("one");
  fireEvent.click(screen.getByText("General settings"));
  fireEvent.click(await screen.findByText("Discard changes and continue"));
  await waitFor(() => expect(router.state.location.state).toBeNull());
  router.dispose();
});
