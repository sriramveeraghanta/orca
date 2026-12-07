import type { DescendantTreeVerdict } from '../pty/process-retirement/pty-descendant-exit-verification'
import {
  childrenByParent,
  descendants
} from '../../shared/process-observation/tables/process-tree-walk'
import {
  readWindowsProcessCreationTime,
  readWindowsProcessIdentityTableFresh,
  type WindowsProcessIdentityRow
} from './windows-process-table'

/** A process told apart from later holders of its pid by its creation time. */
export type WindowsProcessIdentity = { pid: number; born: number }

export type WindowsProcessTreeSnapshot = {
  root: WindowsProcessIdentity
  members: readonly WindowsProcessIdentity[]
}

/**
 * The root's descendants by parent pid. Windows keeps a dead parent's pid on its children, so a
 * child born before its listed parent belongs to an earlier holder of that pid. Null when the
 * root's pid now names another process. A child whose creation time is unknown is left out, or
 * when `strict` (it may be the root's) makes the whole result null.
 */
export function windowsProcessDescendants(
  rows: readonly WindowsProcessIdentityRow[],
  root: WindowsProcessIdentity,
  strict: boolean
): WindowsProcessIdentity[] | null {
  const born = new Map(rows.map((row) => [row.pid, row.creationTimeMs] as const))
  if (born.has(root.pid) && born.get(root.pid) !== root.born) {
    return null
  }
  const found: WindowsProcessIdentity[] = []
  let unknownChild = false
  const children = childrenByParent(rows.map((row) => [row.pid, row.ppid] as const))
  descendants(children, root.pid, (pid, parent) => {
    const childBorn = born.get(pid)
    const parentBorn = parent === root.pid ? root.born : born.get(parent)
    unknownChild ||= childBorn === undefined
    if (childBorn === undefined || parentBorn === undefined || childBorn < parentBorn) {
      return false
    }
    found.push({ pid, born: childBorn })
    return true
  })
  return strict && unknownChild ? null : found
}

export type WindowsTreeSnapshotFailureReason =
  | 'table-unreadable'
  | 'root-pid-reused'
  | 'ambiguous-descendant'

export type WindowsTreeSnapshotResult =
  | { snapshot: WindowsProcessTreeSnapshot; reason?: undefined }
  | { snapshot: null; reason: WindowsTreeSnapshotFailureReason }

/** Snapshots descendants of a known `(pid, born)` identity; fails closed on unreadable table, PID reuse, or unknown age. */
export async function snapshotWindowsProcessTreeByIdentity(
  root: WindowsProcessIdentity,
  rootExitedAtMs?: number
): Promise<WindowsTreeSnapshotResult> {
  const rows = await readWindowsProcessIdentityTableFresh().catch(() => null)
  if (!rows) {
    return { snapshot: null, reason: 'table-unreadable' }
  }
  const rootReused = rows.some(
    (row) =>
      (row.pid === root.pid && row.creationTimeMs !== root.born) ||
      (rootExitedAtMs !== undefined &&
        row.ppid === root.pid &&
        (row.creationTimeMs === undefined || row.creationTimeMs > rootExitedAtMs))
  )
  if (rootReused) {
    return { snapshot: null, reason: 'root-pid-reused' }
  }
  const members = windowsProcessDescendants(rows, root, true)
  return members
    ? { snapshot: { root, members } }
    : { snapshot: null, reason: 'ambiguous-descendant' }
}

/** Call while the root's handle is held, so its pid is still its own. Null when unreadable. */
export async function snapshotWindowsProcessTree(
  rootPid: number
): Promise<WindowsProcessTreeSnapshot | null> {
  const born = readWindowsProcessCreationTime(rootPid)
  if (born === null) {
    return null
  }
  return (await snapshotWindowsProcessTreeByIdentity({ pid: rootPid, born })).snapshot
}

/** Ends each member still running as itself, as taskkill /T would; the verify sees its later children. */
export function terminateWindowsProcessTreeMembers(snapshot: WindowsProcessTreeSnapshot): void {
  for (const { pid, born } of snapshot.members) {
    if (readWindowsProcessCreationTime(pid) !== born) {
      continue
    }
    try {
      // TerminateProcess on Windows.
      process.kill(pid)
    } catch {
      // Already gone or denied; the verify reports whatever still runs.
    }
  }
}

/**
 * 'exited' once no member runs (its pid is gone or names a later process) and nothing runs that
 * the root or a member started. The root's own exit is the caller's to prove, unless `withRoot`
 * checks it too. Like taskkill /T, it cannot see a process whose parent was already gone when the
 * snapshot was taken, nor one started after it by a non-member whose own parent has since exited.
 */
export async function verifyWindowsProcessTreeGone(
  snapshot: WindowsProcessTreeSnapshot,
  withRoot = false
): Promise<DescendantTreeVerdict> {
  const rows = await readWindowsProcessIdentityTableFresh().catch(() => null)
  if (!rows) {
    return 'unverifiable'
  }
  const tree = new Map([snapshot.root, ...snapshot.members].map((m) => [m.pid, m.born] as const))
  const listed = new Map(rows.map((row) => [row.pid, row.creationTimeMs] as const))
  let verdict: DescendantTreeVerdict = 'exited'
  for (const { pid, ppid, creationTimeMs: born } of rows) {
    const memberBorn = pid === snapshot.root.pid && !withRoot ? undefined : tree.get(pid)
    const parentBorn = tree.get(ppid)
    if (memberBorn === undefined && parentBorn === undefined) {
      continue
    }
    if (born === undefined) {
      // It may be a member or a member's child; nothing here can prove it is not.
      verdict = 'unverifiable'
      continue
    }
    if (born === memberBorn) {
      return 'live'
    }
    // A child of a tree process, unless it is older than it or a later holder of its pid started it.
    const holderBorn = listed.get(ppid)
    const reusedBefore = holderBorn !== undefined && holderBorn !== parentBorn && born >= holderBorn
    if (parentBorn !== undefined && born >= parentBorn && !reusedBefore) {
      return 'live'
    }
  }
  return verdict
}

type WindowsTreeLateSnapshotReason =
  | WindowsTreeSnapshotFailureReason
  | 'killed-without-snapshot'
  | 'root-identity-missing'
  | 'members-verified-gone'
  | 'members-still-live'
  | 'verify-unverifiable'

const LATE_VERDICT_REASON: Record<DescendantTreeVerdict, WindowsTreeLateSnapshotReason> = {
  exited: 'members-verified-gone',
  live: 'members-still-live',
  unverifiable: 'verify-unverifiable'
}

export type WindowsTreeTrackerDeps = {
  site: string
  exited: () => boolean
  rootExit: Promise<void>
  waitForRootExit: () => Promise<void>
  rootIdentity?: WindowsProcessIdentity | null
  externalKill?: () => boolean
  log?: (event: string, details?: Record<string, unknown>) => void
}

/** Tracks a Windows tree snapshot across forced reaps; a late snapshot cleans up reachable members and detects live ones, but cannot prove the whole tree exited. */
export function createWindowsProcessTreeTracker(deps: WindowsTreeTrackerDeps) {
  let snapshot: WindowsProcessTreeSnapshot | null | undefined
  let snapshotIsLate = false
  let lateMembersVerifiedGone = false
  let killedWithoutSnapshot = false
  let rootPidReused = false
  let rootExitedAtMs: number | null = null
  let lateCapture: Promise<void> | null = null
  let pendingLateLog = false

  void deps.rootExit.then(() => {
    rootExitedAtMs ??= Date.now()
  })

  const rootIdentityFor = (rootPid: number): WindowsProcessIdentity | null =>
    deps.rootIdentity && deps.rootIdentity.pid === rootPid ? deps.rootIdentity : null
  const killedBeforeSnapshot = (): boolean =>
    killedWithoutSnapshot || deps.externalKill?.() === true

  const logLate = (
    pid: number,
    outcome: DescendantTreeVerdict,
    reason: WindowsTreeLateSnapshotReason,
    memberCount?: number
  ): void =>
    deps.log?.('windows-tree-late-snapshot', {
      site: deps.site,
      pid,
      outcome,
      reason,
      ...(memberCount !== undefined ? { memberCount } : {})
    })

  const startLateCapture = (root: WindowsProcessIdentity): Promise<void> =>
    (lateCapture ??= (async () => {
      try {
        if (rootExitedAtMs === null) {
          await deps.waitForRootExit()
          rootExitedAtMs ??= Date.now()
        }
        const captured = killedBeforeSnapshot()
          ? null
          : await snapshotWindowsProcessTreeByIdentity(root, rootExitedAtMs)
        if (!captured || killedBeforeSnapshot()) {
          logLate(root.pid, 'unverifiable', 'killed-without-snapshot')
          return
        }
        if (!captured.snapshot) {
          rootPidReused ||= captured.reason === 'root-pid-reused'
          logLate(root.pid, 'unverifiable', captured.reason)
          return
        }
        snapshot = captured.snapshot
        snapshotIsLate = true
        lateMembersVerifiedGone = false
        pendingLateLog = true
      } finally {
        lateCapture = null
      }
    })())

  return {
    async snapshotBeforeKill(rootPid: number): Promise<void> {
      if (snapshot !== undefined) {
        return
      }
      const root = rootIdentityFor(rootPid)
      if (!root) {
        snapshot = await snapshotWindowsProcessTree(rootPid)
        return
      }
      const captured = await snapshotWindowsProcessTreeByIdentity(root)
      rootPidReused ||= captured.reason === 'root-pid-reused'
      snapshot = captured.snapshot
    },
    markKillAttempted(): void {
      killedWithoutSnapshot ||= !snapshot
    },
    /** Takes one spawn-identity snapshot before an external job kill; undefined when already captured or ineligible. */
    captureLateSnapshot(rootPid: number): Promise<void> | undefined {
      const root =
        snapshot || !deps.exited() || killedBeforeSnapshot() || rootPidReused
          ? null
          : rootIdentityFor(rootPid)
      return root ? startLateCapture(root) : undefined
    },
    /** True once the root exited and no remaining snapshot/verification can prove the whole tree. */
    isUnobservable(rootPid: number | undefined): boolean {
      if (!deps.exited()) {
        return false
      }
      if (snapshot) {
        return snapshotIsLate && lateMembersVerifiedGone
      }
      return (
        killedBeforeSnapshot() ||
        rootPidReused ||
        rootPid === undefined ||
        !rootIdentityFor(rootPid)
      )
    },
    async verifyGone(rootPid: number): Promise<DescendantTreeVerdict> {
      if (!snapshot) {
        if (!deps.exited()) {
          return 'unverifiable'
        }
        const root = rootIdentityFor(rootPid)
        const refused: WindowsTreeLateSnapshotReason | null = killedBeforeSnapshot()
          ? 'killed-without-snapshot'
          : !root
            ? 'root-identity-missing'
            : rootPidReused
              ? 'root-pid-reused'
              : null
        if (refused || !root) {
          logLate(rootPid, 'unverifiable', refused ?? 'root-identity-missing')
          return 'unverifiable'
        }
        await startLateCapture(root)
        if (!snapshot) {
          return 'unverifiable'
        }
      }
      terminateWindowsProcessTreeMembers(snapshot)
      // Node reports a just-terminated root's exit asynchronously.
      await deps.waitForRootExit()
      const rawVerdict: DescendantTreeVerdict = deps.exited()
        ? await verifyWindowsProcessTreeGone(snapshot)
        : 'unverifiable'
      // A late walk misses grandchildren whose parent already exited, so it cannot prove full exit.
      const verdict: DescendantTreeVerdict =
        snapshotIsLate && rawVerdict === 'exited' ? 'unverifiable' : rawVerdict
      if (snapshotIsLate) {
        lateMembersVerifiedGone = rawVerdict === 'exited'
      }
      if (pendingLateLog) {
        pendingLateLog = false
        logLate(rootPid, verdict, LATE_VERDICT_REASON[rawVerdict], snapshot.members.length)
      }
      return verdict
    }
  }
}
