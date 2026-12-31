import { useContext, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { AuthContext, type DeviceSelection } from "./auth";

type Props = { to: string; state: DeviceSelection; children: ReactNode };

// History may outlive both a tab's session and a full page reload. Put only
// an opaque reference there, and never reuse it for a different client.
export default function DeviceLink(props: Props) {
  return <ScopedLink key={JSON.stringify(props.state)} {...props} />;
}

function ScopedLink({ to, state, children }: Props) {
  const links = useContext(AuthContext)?.deviceLinks;
  const [ref] = useState(() => crypto.randomUUID());
  return (
    <Link
      to={to}
      state={{ deviceRef: ref }}
      onClick={() => {
        if (!links) return;
        links.set(ref, state);
        // Keep only recent selections, even in a long-lived desktop tab.
        if (links.size > 256) {
          const first = links.keys().next();
          if (!first.done) links.delete(first.value);
        }
      }}
    >
      {children}
    </Link>
  );
}
