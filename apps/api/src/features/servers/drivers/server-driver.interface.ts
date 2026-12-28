export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export interface DirEntryInfo {
  name: string;
  type: "file" | "directory" | "symlink" | "other";
  size: number;
  permissions?: string;
  modifiedAt?: string;
}

export interface SystemInfoResult {
  hostname: string;
  platform: string;
  kernel: string;
  uptime: string;
  memorySummary: string;
  diskSummary: string;
  cpuCores: string;
}

export interface ReadFileOptions {
  startLine?: number;
  endLine?: number;
  tailLines?: number;
  lineNumbers?: boolean;
}

export interface EditFileOptions {
  oldText: string;
  newText: string;
  replaceAll?: boolean;
}

export interface EditFileResult {
  ok: boolean;
  path: string;
  replacements: number;
  bytesBefore: number;
  bytesAfter: number;
}

export interface SearchFilesOptions {
  path: string;
  pattern: string;
  regex?: boolean;
  caseSensitive?: boolean;
  glob?: string;
  maxResults?: number;
}

export interface SearchMatch {
  file: string;
  line: number;
  text: string;
}

export interface SearchFilesResult {
  matches: SearchMatch[];
  truncated: boolean;
}

export interface FindFilesOptions {
  path: string;
  pattern: string;
  type?: "all" | "file" | "directory";
  maxDepth?: number;
  maxResults?: number;
}

export interface FindFilesResult {
  paths: string[];
  truncated: boolean;
}

export interface BackgroundExecCallbacks {
  onStdout: (chunk: string) => void;
  onStderr: (chunk: string) => void;
  onExit: (exitCode: number) => void;
  onError: (err: Error) => void;
}

export interface BackgroundExecHandle {
  cancel: () => void;
}

export interface ResolvePathOptions {
  /**
   * When true (default), follows symlinks including the final path component
   * (including dangling symlinks). When false, resolves parent directories
   * canonically while keeping the final path component as-is (for unlink/rename).
   */
  followFinalSymlink?: boolean;
}

export interface ServerExecutor {
  resolveRealPath(
    targetPath: string,
    options?: ResolvePathOptions,
  ): Promise<string>;
  exec(
    command: string,
    options?: { cwd?: string; timeoutMs?: number },
  ): Promise<ExecResult>;
  startBackgroundExec(
    command: string,
    options: { cwd?: string; timeoutMs?: number },
    callbacks: BackgroundExecCallbacks,
  ): BackgroundExecHandle;
  readFile(filePath: string, options?: ReadFileOptions): Promise<string>;
  readFileBuffer(filePath: string, maxBytes?: number): Promise<Buffer>;
  writeFile(filePath: string, content: string): Promise<void>;
  writeFileBuffer(filePath: string, data: Buffer): Promise<void>;
  editFile(filePath: string, options: EditFileOptions): Promise<EditFileResult>;
  deleteFile(filePath: string, options?: { recursive?: boolean }): Promise<void>;
  moveFile(sourcePath: string, targetPath: string): Promise<void>;
  listDir(dirPath: string): Promise<DirEntryInfo[]>;
  searchFiles(options: SearchFilesOptions): Promise<SearchFilesResult>;
  findFiles(options: FindFilesOptions): Promise<FindFilesResult>;
  getSystemInfo(): Promise<SystemInfoResult>;
}
