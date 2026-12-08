"use client";

import { createContext } from "react";

// Personal gateways retain their inline guide. Hosted guides share the workspace rail.
export const WorkspaceGuideSlot = createContext<HTMLElement | null | undefined>(undefined);

export type WorkspaceNavigationGuard = (locked: boolean, leave?: (next: () => void) => void) => void;
