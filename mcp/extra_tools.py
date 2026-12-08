"""Register the nine configurable extensions alongside generated OpenAPI tools."""
import asyncio
import base64
import hashlib
import posixpath
from urllib.parse import quote

from fastmcp.exceptions import ToolError
from fastmcp.tools.tool import ToolResult
from mcp.types import BlobResourceContents, EmbeddedResource, ImageContent, ToolAnnotations
from typing_extensions import NotRequired, TypedDict

from extras import (ArchiveLimits, Jobs, apply_patch, directory,
                    export_zip, image_mime, import_zip, search_files)
from transfer import TransferError, env_limit, rest_target


class OpenAIFile(TypedDict):
    download_url: str
    file_id: str
    mime_type: NotRequired[str]
    file_name: NotRequired[str]


def embedded_export(data, name, mime, **metadata):
    digest = hashlib.sha256(data).hexdigest()
    # Identifier only, never an HTTP download endpoint.
    uri = f'https://sandboxd-files.invalid/embedded/{digest}/{quote(name, safe="")}'
    return ToolResult(content=[EmbeddedResource(type='resource', resource=BlobResourceContents(
        uri=uri, mimeType=mime, blob=base64.b64encode(data).decode('ascii')))],
        structured_content={'file_name':name,'mime_type':mime,'bytes':len(data),'sha256':digest,
            'embedded':True,'delivery_mode':'embedded_resource', **metadata})


def register_extra_tools(tool, rest, files, attachment_fetch, hosts, upload_limit, download_limit, *, events=None):
    limits = ArchiveLimits(
        expanded=env_limit('FILE_ARCHIVE_MAX_EXPANDED_BYTES', 64*1024*1024),
        entries=env_limit('FILE_ARCHIVE_MAX_ENTRIES', 2048))
    image_limit = min(download_limit, env_limit('FILE_IMAGE_MAX_BYTES', 4*1024*1024))
    jobs = Jobs(rest, files)
    if events is not None:
        events.bind(jobs, rest)
    # Avoid several concurrent large ZIP/image operations exhausting MCP RAM.
    heavy = asyncio.Lock()

    @tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
    async def sandbox_view_image(sandbox_id: str, path: str) -> ToolResult:
        """Return a PNG, JPEG, GIF or WebP from a sandbox as native MCP ImageContent for visual inspection. No screenshot is taken. Rendering depends on the MCP client."""
        try:
            async with heavy:
                data = await asyncio.to_thread(files.get, sandbox_id, path, image_limit)
                mime = image_mime(data)
                return ToolResult(content=[ImageContent(type='image',data=base64.b64encode(data).decode('ascii'),mimeType=mime)],
                    structured_content={'path':path,'mime_type':mime,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()})
        except TransferError as exc:
            raise ToolError(str(exc)) from None

    @tool(meta={'openai/fileParams':['file']}, annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True))
    async def sandbox_upload_archive(sandbox_id: str, destination: str, file: OpenAIFile) -> dict:
        """Import an attached ZIP into a NEW absolute directory inside a running sandbox. Parent must exist. Rejects traversal, duplicate paths, symlinks, special files, encryption and excessive expansion. ZIP only; no overwrite. A failed transfer may leave a partial directory."""
        try:
            async with heavy:
                directory(destination)
                rest_target('http://sandboxd', sandbox_id, '/tmp/check')
                data = await asyncio.to_thread(attachment_fetch, file['download_url'], upload_limit, hosts)
                return await import_zip(rest, files, sandbox_id, destination, data, limits)
        except TransferError as exc:
            raise ToolError(str(exc)) from None

    @tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
    async def sandbox_download_directory(sandbox_id: str, path: str) -> ToolResult:
        """Export a sandbox directory as a ZIP embedded in the MCP result. Includes regular files and empty directories, skips symlinks/special files (reported). Bounded archive sizes. Pause writers for a consistent copy. Client download support required; no public URL."""
        try:
            async with heavy:
                data, metadata = await export_zip(rest, files, sandbox_id, path, limits, download_limit)
                name = (posixpath.basename(directory(path)) or 'sandbox-root') + '.zip'
                return embedded_export(data, name, 'application/zip', **metadata)
        except TransferError as exc:
            raise ToolError(str(exc)) from None

    @tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True))
    async def sandbox_exec_async(sandbox_id: str, command: str, cwd: str | None = None) -> dict:
        """Launch a foreground-style command asynchronously in a dedicated persistent shell session. Do not append & or daemonize the command. Returns job_id immediately after launch. Poll sandbox_job_status to obtain the exit code and release its session slot, or subscribe to sandbox.job.completed before launch if MCP Events is enabled; sandbox_job_logs reads logs. Sandbox TTL/idle limits still apply."""
        try:
            result = await jobs.start(sandbox_id, command, cwd)
            return events.track(result) if events is not None else result
        except TransferError as exc:
            raise ToolError(str(exc)) from None

    @tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    async def sandbox_job_status(sandbox_id: str, job_id: str) -> dict:
        """Get job state and exit code when available. Reaps the job's dedicated shell session after completion, failure or interruption. Logs remain until sandbox destruction; status requires the sandbox to be running."""
        try:
            result = await jobs.status(sandbox_id, job_id)
            return events.observe(result) if events is not None else result
        except TransferError as exc:
            raise ToolError(str(exc)) from None

    @tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
    async def sandbox_job_logs(sandbox_id: str, job_id: str, offset: int = 0, limit: int = 16384) -> dict:
        """Read combined stdout/stderr incrementally from a job. Supply next_offset for subsequent reads. Offsets count bytes; has_more means more bytes currently available, not that the job is still running. UTF-8 replacement is used at split boundaries. Limit 1–65536 bytes."""
        try:
            return await jobs.logs(sandbox_id, job_id, offset, limit)
        except TransferError as exc:
            raise ToolError(str(exc)) from None

    @tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    async def sandbox_job_cancel(sandbox_id: str, job_id: str) -> dict:
        """Cancel a job by closing its dedicated sandbox shell session/process group. Preserves completed exit status if it already finished. Does not destroy the sandbox. Commands must not detach from the session; inspect separately detached services if needed."""
        try:
            result = await jobs.cancel(sandbox_id, job_id)
            return events.observe(result) if events is not None else result
        except TransferError as exc:
            raise ToolError(str(exc)) from None

    @tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    async def sandbox_apply_patch(sandbox_id: str, cwd: str, patch: str, strip: int = 1, dry_run: bool = False) -> dict:
        """Check and apply a unified diff using patch INSIDE the sandbox. cwd must be absolute. strip=1 removes a/ and b/ prefixes. dry_run=true checks only. Requires GNU/BusyBox patch with --dry-run. Not transactional; inspect errors and changed files."""
        try:
            return await apply_patch(rest, sandbox_id, cwd, patch, strip, dry_run)
        except TransferError as exc:
            raise ToolError(str(exc)) from None

    @tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
    async def sandbox_search_files(sandbox_id: str, path: str, pattern: str, regex: bool = False,
                                   case_sensitive: bool = True, max_results: int = 100) -> dict:
        """Search file contents recursively using grep inside the sandbox; literal by default, extended regex optionally. Returns at most 200 file:line:match lines, each capped at 1024 bytes. Reports truncation/errors. No host search. Requires grep, cut and head in the sandbox."""
        try:
            return await search_files(rest, sandbox_id, path, pattern, regex, case_sensitive, max_results)
        except TransferError as exc:
            raise ToolError(str(exc)) from None
