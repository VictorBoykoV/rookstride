import { Icon } from "@/components/icons";
export { Icon };
export function Out({ to, children, className = "", arrow = true, ...args }) {
  return (
    <a
      className={className}
      href={to}
      target={to.startsWith("/") ? undefined : "_blank"}
      rel="noreferrer noopener"
      {...args}
    >
      {children}
      {arrow && <Icon name={to.startsWith("/") ? "arrow" : "external"} />}
    </a>
  );
}
export function Play({ pause = false }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9.5" />
      <path
        fill="currentColor"
        stroke="none"
        d={
          pause
            ? "M8.5 8h2.5v8H8.5zM13 8h2.5v8H13Z"
            : "M10 7.6L16.5 12 10 16.4Z"
        }
      />
    </svg>
  );
}
export function Choices({ label, items, value, set }) {
  return (
    <div className="choices" role="group" aria-label={label}>
      {items.map(([key, title]) => (
        <button key={key} aria-pressed={key === value} onClick={() => set(key)}>
          {title}
        </button>
      ))}
    </div>
  );
}
