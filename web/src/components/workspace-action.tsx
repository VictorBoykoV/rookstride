import { WorkspaceIcon } from "./workspace-icons";
import styles from "./workspace-access.module.css";

export function WorkspaceAction({ icon, title, hint }: {
  icon: Parameters<typeof WorkspaceIcon>[0]["name"];
  title: string;
  hint: string;
}) {
  return <span className={styles.action}>
    <span className={styles.actionIcon}><WorkspaceIcon name={icon} /></span>
    <span><strong>{title}</strong><small>{hint}</small></span>
    <WorkspaceIcon name="ChevronRight" />
  </span>;
}
