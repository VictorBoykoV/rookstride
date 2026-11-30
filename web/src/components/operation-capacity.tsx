import styles from "./operation-capacity.module.css";

export function OperationCapacity({ filled, limit }: { filled: number; limit: number }) {
  return (
    <span className={styles.segments} aria-hidden="true">
      {Array.from({ length: limit }, (_, index) => (
        <span key={index} data-filled={index < filled ? "true" : undefined} />
      ))}
    </span>
  );
}
