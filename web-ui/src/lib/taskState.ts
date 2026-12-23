export interface TabTaskState {
  taskId: string | null;
  progress: string[];
  result: unknown;
  failureReason: string | null;
  runError: string | null;
}

export function taskPillLabel(tabTask: TabTaskState): string {
  if (!tabTask.taskId) return "idle";
  if (tabTask.failureReason) return "failed";
  if (tabTask.result && typeof tabTask.result === "object") {
    const status = String((tabTask.result as { status?: string }).status ?? "");
    if (status === "Cancelled") return "cancelled";
    if (status === "Failed") return "failed";
    if (status === "Running" || status === "Pending") return "running";
    if (status === "Completed") return "complete";
  }
  if (tabTask.result) return "complete";
  return "running";
}

export function isTaskRunning(tabTask: TabTaskState): boolean {
  return taskPillLabel(tabTask) === "running";
}