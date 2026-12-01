"""Static scan of Terraform source (WP3).

Runs after `terraform init` (so `.terraform/modules/**` is present) and before ANY plan process,
because Terraform can execute code and read data during plan. Anything that could run code, read
data, reach outside the checkout or fall outside Butterfly's v1 scope is rejected here.

Structural bans (no path reasoning, version 1 needs none of these):
- every file-reading function (file, fileexists, fileset, filebase64, filesha*, filemd5,
  templatefile, ...) and every namespaced call (`provider::`, `core::`), anywhere in a template
  string, in values AND object keys, in .tf and .tf.json;
- a root module without an explicit `backend "s3"` (the implicit local backend reads local state),
  and any argument inside it (it must be an empty, partial configuration);
- the whole-identifier tokens `provisioner` and `external`, anywhere in the text;
- a `.terraform.lock.hcl` naming any provider outside the allow-list;
- any resource type outside attributes.SUPPORTED_TYPES.

Defense in depth against parser differentials (python-hcl2 adds magic keys such as `__is_block__`
and `__comments__` to its output): before any parsing, a raw lexical layer runs on the text of every
.tf, .tf.json, .tfvars, .tfvars.json and lock file, and on every decoded JSON string and key. It
rejects a file-reading function name or a `::` namespaced name followed by `(` (comments and
whitespace allowed in between), anywhere, including in strings and comments, and any token that
starts with `__` (reserved by the parser). False positives are accepted: they fail closed.
Every symlink in the tree is rejected; the only symlinks accepted are provider packages under
`.terraform/providers` that resolve into the trusted plugin dir (post-init phase).

Runner contract (two phases; the plan never runs unless both pass):
1. scan_source(checkout) on the fresh checkout, BEFORE `terraform init`. Rejects any `.terraform/`
   directory, any `*.tfstate*` file, any symlink and `terraform.d/**` anywhere, with no exceptions,
   and every non-local module source (init would fetch it before any check), plus every rule above.
2. `terraform init -plugin-dir=<trusted mirror> -backend-config=<runner's own file> -input=false`.
   The checkout's `backend "s3" {}` must be empty (partial configuration): bucket, key, region,
   role and every other backend argument come only from the trusted runner's own config, never
   from the checkout. `-plugin-dir` disables every
   registry/network provider install; never rely on TF_PLUGIN_CACHE_DIR (a cache miss downloads).
3. scan_initialized(checkout, trusted_plugin_dir) after init, before plan. Everything in phase 1
   except the `.terraform/` ban, plus: every entry under `.terraform/providers` is a directory on the
   registry.terraform.io/hashicorp/aws path or a symlink whose realpath is inside trusted_plugin_dir;
   `.terraform/plugin_path` lists exactly trusted_plugin_dir; `.terraform/terraform.tfstate` holds
   only s3 backend settings and no resources; `.terraform/` holds nothing else; non-local modules
   are vendored under `.terraform/modules` and scanned.

Design rules:
- Fail closed. A file that cannot be parsed or analysed is a finding, never a skip.
- Allow-lists, not deny-lists, for providers, resource types, data source types and top-level block kinds.
- Pure and deterministic: no network, no subprocess, no AWS. Findings are de-duplicated and sorted.

Known limit: expressions are analysed on python-hcl2's output, so a parser differential between
python-hcl2 and Terraform's own HCL parser is not covered. The plan runs afterwards in a role with
no secrets and no network; this scan is the first of those layers, not the only one.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import hcl2

from engine.attributes import is_out_of_scope

# ---------------------------------------------------------------- policy constants

ALLOWED_PROVIDERS = frozenset({"hashicorp/aws"})
ALLOWED_DATA_TYPES = frozenset({"aws_caller_identity", "aws_region", "aws_partition"})
ALLOWED_BACKENDS = frozenset({"s3"})
# Arguments allowed inside `provider "aws"` and `backend "s3"`. Everything else is rejected: profiles
# and shared config files can name a `credential_process` (runs a program), endpoints and proxies
# redirect signed requests, assume_role switches identity.
ALLOWED_PROVIDER_ARGS = frozenset({
    "region", "alias", "default_tags", "ignore_tags", "allowed_account_ids", "forbidden_account_ids",
})
# The checkout's `backend "s3"` block must be EMPTY (partial configuration): every argument comes
# from the trusted runner via `terraform init -backend-config=...`, never from the checkout.
SOURCE_BACKEND_ARGS: frozenset[str] = frozenset()
# Arguments the runner may supply; only used to validate `.terraform/terraform.tfstate` after init.
ALLOWED_BACKEND_ARGS = frozenset({
    "bucket", "key", "region", "encrypt", "kms_key_id", "dynamodb_table", "use_lockfile",
    "workspace_key_prefix", "profile",
})
# Terraform's implicit local provider mirror in the working directory: a committed binary there
# would be installed as hashicorp/aws.
PLUGIN_DIR_NAMES = frozenset({"terraform.d"})
# resource types that run code or hold arbitrary triggers
FORBIDDEN_RESOURCE_TYPES = frozenset({"null_resource", "terraform_data"})
IAM_RESOURCE_PREFIX = "aws_iam_"  # IAM is out of scope in version 1 (AGENTS.md)
# functions that read the local filesystem: banned outright wherever an expression is evaluated
FILE_FUNCTIONS = frozenset({
    "file", "filebase64", "templatefile", "filemd5", "filesha1", "filesha256", "filesha512",
    "filebase64sha256", "filebase64sha512", "fileexists", "fileset", "abspath",
})
# top-level block kinds that are allowed at all; everything else (ephemeral, import, action,
# list, ...) can read data or run code at plan time and is rejected
ALLOWED_BLOCK_KINDS = frozenset({
    "terraform", "provider", "resource", "data", "module", "variable", "output", "locals",
    "moved", "removed", "check", "//",
})
_BLOCK_LABELS = {  # number of labels per block kind
    "terraform": 0, "provider": 1, "resource": 2, "data": 2, "module": 1, "variable": 1,
    "output": 1, "locals": 0, "moved": 0, "removed": 0, "check": 1,
}
MODULES_CACHE = Path(".terraform") / "modules"
REGISTRY_HOST = "registry.terraform.io/"
_REGISTRY_HOST = REGISTRY_HOST

# rule names
R_UNPARSEABLE = "unparseable-file"
R_PROVIDER = "provider-not-allowed"
R_DATA_EXTERNAL = "data-external"
R_DATA_HTTP = "data-http"
R_DATA = "data-source-not-allowed"
R_PROVIDER_FN = "provider-function"
R_PROVISIONER = "provisioner"
R_FORBIDDEN_RESOURCE = "forbidden-resource-type"
R_IAM = "iam-out-of-scope"
R_FILE_FN = "file-function"
R_BACKEND_MISSING = "backend-missing"
R_STATE = "committed-state-file"
R_PROVIDER_BINARIES = "committed-provider-binaries"
R_LOCK = "lock-file-provider-not-allowed"
R_COMMITTED_TF_DIR = "committed-terraform-dir"
R_INIT_DIR = "unexpected-init-artifact"
R_MODULE_SOURCE = "module-source-not-local"
R_MODULE_OUTSIDE = "module-source-outside-root"
R_BACKEND = "backend-not-allowed"
R_BLOCK = "block-not-allowed"
R_SYMLINK = "symlink"
R_RESERVED = "reserved-identifier"
R_ROOT = "no-terraform-files"
R_OUT_OF_SCOPE = "type-out-of-scope"
R_PROVIDER_ARG = "provider-argument-not-allowed"
R_BACKEND_ARG = "backend-argument-not-allowed"
R_PLUGIN_DIR = "local-plugin-directory"


@dataclass(frozen=True, order=True)
class Finding:
    file: str  # path relative to the scanned root, posix separators
    rule: str
    detail: str


@dataclass(frozen=True)
class ScanResult:
    ok: bool
    findings: tuple[Finding, ...]


# ---------------------------------------------------------------- normalisation helpers

def _unquote(s: str) -> str:
    return s[1:-1] if len(s) >= 2 and s[0] == '"' and s[-1] == '"' else s


def _key(k: Any) -> str:
    return _unquote(k) if isinstance(k, str) else str(k)


def _val(v: Any) -> Any:
    """A literal string attribute value, unquoted; other values unchanged."""
    if isinstance(v, list) and len(v) == 1:
        v = v[0]
    return _unquote(v) if isinstance(v, str) else v


def _get(body: Any, name: str) -> Any:
    if isinstance(body, dict):
        for k, v in body.items():
            if _key(k) == name:
                return v
    return None


def _blocks(val: Any, nlabels: int, prefix: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Any]]:
    """Yield (labels, body) for a block collection in either python-hcl2 or .tf.json shape."""
    if isinstance(val, list):
        for item in val:
            yield from _blocks(item, nlabels, prefix)
    elif isinstance(val, dict):
        if nlabels == 0:
            yield prefix, val
        else:
            for k, v in val.items():
                if k == "__is_block__":
                    continue
                yield from _blocks(v, nlabels - 1, prefix + (_key(k),))


def _walk(node: Any, path: tuple[str, ...]) -> Iterator[tuple[tuple[str, ...], str | None, str | None]]:
    """Yield (path, key, string) for every dict key and every string in the tree."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "__is_block__":
                continue
            nk = _key(k)
            yield path + (nk,), nk, None
            yield from _walk(v, path + (nk,))
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item, path)
    elif isinstance(node, str):
        yield path, None, node


def _norm_provider_source(src: str) -> str:
    s = src.strip().lower()
    if s.startswith(_REGISTRY_HOST):
        s = s[len(_REGISTRY_HOST):]
    return s if "/" in s else f"hashicorp/{s}"


def _norm_module_source(src: str) -> str:
    s = src.strip()
    return s[len(_REGISTRY_HOST):] if s.startswith(_REGISTRY_HOST) else s


_ALLOWED_PROVIDER_NAMES = frozenset(s.rsplit("/", 1)[-1] for s in ALLOWED_PROVIDERS)


def _inside(path: Path, root_real: Path) -> bool:
    return path == root_real or root_real in path.parents


# ---------------------------------------------------------------- expression analysis

# A namespaced function call: `provider::ns::fn(` or `core::fn(`. Matched on the whole template string,
# literal parts included (over-matching fails closed). `arn:aws:s3:::b` and `iam::${...}` do not match.
_NAMESPACED_CALL_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\s*::\s*[A-Za-z_]")
# A file-function name as a whole identifier, wherever it appears in a template string.
_FILE_FN_RE = re.compile(r"(?<![A-Za-z0-9_-])(" + "|".join(sorted(FILE_FUNCTIONS)) + r")(?![A-Za-z0-9_-])")


_GAP = r"(?:\s|/\*.*?\*/|#[^\n]*|//[^\n]*)*"  # whitespace and comments between tokens
_LEX_FILE_CALL = re.compile(r"(?<![A-Za-z0-9_-])(" + "|".join(sorted(FILE_FUNCTIONS)) + r")" + _GAP + r"\(",
                            re.DOTALL)
_LEX_NS_CALL = re.compile(r"::" + _GAP + r"[A-Za-z_][A-Za-z0-9_-]*" + _GAP + r"\(", re.DOTALL)
_LEX_RESERVED = re.compile(r"(?<![A-Za-z0-9_-])__")
# Whole-identifier tokens rejected anywhere (strings and comments too), whatever a parser makes of them.
_LEX_PROVISIONER = re.compile(r"(?<![A-Za-z0-9_-])provisioner(?![A-Za-z0-9_-])")
_LEX_EXTERNAL = re.compile(r"(?<![A-Za-z0-9_-])external(?![A-Za-z0-9_-])")
LEXICAL_SUFFIXES = (".tf", ".tf.json", ".tfvars", ".tfvars.json")


def _lexical(text: str) -> set[tuple[str, str]]:
    """Raw lexical layer: runs on text, never on parser output."""
    out = set()
    m = _LEX_FILE_CALL.search(text)
    if m:
        out.add((R_FILE_FN, f"file-reading function {m.group(1)}( in the file text"))
    if _LEX_NS_CALL.search(text):
        out.add((R_PROVIDER_FN, "namespaced (::) function call in the file text"))
    if _LEX_PROVISIONER.search(text):
        out.add((R_PROVISIONER, "token 'provisioner' in the file text"))
    if _LEX_EXTERNAL.search(text):
        out.add((R_DATA_EXTERNAL, "token 'external' in the file text"))
    if _LEX_RESERVED.search(text):
        out.add((R_RESERVED, "token starting with '__' (reserved by the parser) in the file text"))
    return out


def _lexical_json(node: Any) -> set[tuple[str, str]]:
    """The lexical layer on every decoded JSON key and string (JSON escapes can hide names in the bytes)."""
    out: set[tuple[str, str]] = set()
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            for k, v in n.items():
                out |= _lexical(k)
                stack.append(v)
        elif isinstance(n, list):
            stack.extend(n)
        elif isinstance(n, str):
            out |= _lexical(n)
    return out


def _lexical_file(path: Path) -> set[tuple[str, str]]:
    text = path.read_bytes().decode("utf-8")
    out = _lexical(text)
    if path.name.endswith(".json"):
        out |= _lexical_json(json.loads(text))
    return out


def _is_template(s: str) -> bool:
    """True if Terraform evaluates something in this string (.tf expression or .tf.json template)."""
    return "${" in s or "%{" in s


def _check_template(s: str, where: str, add: Any) -> None:
    if not _is_template(s):
        return
    if _NAMESPACED_CALL_RE.search(s):
        add(R_PROVIDER_FN, f"namespaced (provider:: / core::) function call at {where}")
    m = _FILE_FN_RE.search(s)
    if m:
        add(R_FILE_FN, f"file-reading function {m.group(1)}() at {where}")


# ---------------------------------------------------------------- module vendoring

class _ModuleCache:
    """`.terraform/modules/modules.json`, written by `terraform init`: which module calls are vendored."""

    def __init__(self, root_real: Path):
        self.root_real = root_real
        self.cache_dir = Path(os.path.realpath(root_real / MODULES_CACHE))
        self.entries: list[tuple[str, str, Path]] = []  # (key, normalised source, resolved dir)
        try:
            data = json.loads((root_real / MODULES_CACHE / "modules.json").read_text(encoding="utf-8"))
            for e in data["Modules"]:
                self.entries.append((str(e["Key"]), _norm_module_source(str(e["Source"])),
                                     Path(os.path.realpath(root_real / str(e["Dir"])))))
        except Exception:  # missing or malformed: nothing is vendored (fail closed)
            self.entries = []

    def is_vendored(self, file_dir: Path, name: str, source: str) -> bool:
        owner_keys = {k for k, _, d in self.entries if d == file_dir}
        if file_dir == self.root_real:
            owner_keys.add("")
        want = _norm_module_source(source)
        for owner in owner_keys:
            call_key = name if owner == "" else f"{owner}.{name}"
            for key, src, d in self.entries:
                if key == call_key and src == want and d.is_dir() and d != self.cache_dir \
                        and self.cache_dir in d.parents:
                    return True
        return False


# ---------------------------------------------------------------- per-file analysis

def _strip_comments(node: Any) -> Any:
    """python-hcl2 reports comments under a synthetic `__comments__` key; they are not configuration.
    Only applied to python-hcl2 output (.tf, lock files), never to .tf.json, where such a key is real."""
    if isinstance(node, dict):
        return {k: _strip_comments(v) for k, v in node.items() if k != "__comments__"}
    if isinstance(node, list):
        return [_strip_comments(v) for v in node]
    return node


def _load(path: Path) -> dict:
    text = path.read_bytes().decode("utf-8")
    if path.name.endswith(".tf.json"):
        def no_dups(pairs: list[tuple[str, Any]]) -> dict:
            d: dict = {}
            for k, v in pairs:
                if k in d:
                    raise ValueError(f"duplicate JSON key {k!r}")
                d[k] = v
            return d
        doc = json.loads(text, object_pairs_hook=no_dups)
    else:
        doc = _strip_comments(hcl2.loads(text.replace("\r\n", "\n")))
    if not isinstance(doc, dict):
        raise ValueError("top level is not an object")
    return doc


def _analyse(doc: dict, file_dir: Path, root_real: Path, modules: _ModuleCache | None) -> set[tuple[str, str]]:
    """modules=None (source phase, before init): non-local module sources are not checked for vendoring
    yet; init fetches them and the post-init scan checks them."""
    out: set[tuple[str, str]] = set()

    def add(rule: str, detail: str) -> None:
        out.add((rule, detail))

    # generic walk: provisioners anywhere; banned calls in every template string, keys and values
    for path, key, string in _walk(doc, ()):
        where = ".".join(path)
        if key == "provisioner":
            add(R_PROVISIONER, f"provisioner block at {where}")
        if key is not None:
            _check_template(key, where, add)
        if string is not None:
            _check_template(string, where, add)

    for raw_kind, value in doc.items():
        kind = _key(raw_kind)
        if kind not in ALLOWED_BLOCK_KINDS:
            add(R_BLOCK, f"top-level block '{kind}' is not allowed")

    for (rtype, rname), _ in _blocks(_get(doc, "resource"), 2):
        addr = f"{rtype}.{rname}"
        if rtype in FORBIDDEN_RESOURCE_TYPES:
            add(R_FORBIDDEN_RESOURCE, f"resource {addr}: type {rtype} can run code or hold arbitrary triggers")
        elif rtype.startswith(IAM_RESOURCE_PREFIX):
            add(R_IAM, f"resource {addr}: IAM resources are out of scope in version 1")
        elif rtype.split("_", 1)[0] not in _ALLOWED_PROVIDER_NAMES:
            add(R_PROVIDER, f"resource {addr}: type {rtype} belongs to a provider that is not allow-listed")
        elif is_out_of_scope(rtype):
            add(R_OUT_OF_SCOPE, f"resource {addr}: type {rtype} reads data and is out of scope in version 1")

    def check_data(blocks: Any, ctx: str) -> None:
        for (dtype, dname), _ in _blocks(blocks, 2):
            if dtype == "external":
                add(R_DATA_EXTERNAL, f"{ctx}data.external.{dname} runs an arbitrary program")
            elif dtype == "http":
                add(R_DATA_HTTP, f"{ctx}data.http.{dname} makes network requests")
            elif dtype not in ALLOWED_DATA_TYPES:
                add(R_DATA, f"{ctx}data.{dtype}.{dname}: data source type not allow-listed")

    check_data(_get(doc, "data"), "")
    for (cname,), body in _blocks(_get(doc, "check"), 1):
        check_data(_get(body, "data"), f"check.{cname}.")

    def check_args(body: Any, allowed: frozenset[str], rule: str, what: str) -> None:
        if not isinstance(body, dict):
            add(rule, f"{what}: body is not an object")
            return
        for k in body:
            if k == "__is_block__" or k == "//":
                continue
            if _key(k) not in allowed:
                add(rule, f"{what}: argument '{_key(k)}' is not allowed")

    for (pname,), pbody in _blocks(_get(doc, "provider"), 1):
        if pname not in _ALLOWED_PROVIDER_NAMES:
            add(R_PROVIDER, f"provider block '{pname}' is not allow-listed")
        else:
            check_args(pbody, ALLOWED_PROVIDER_ARGS, R_PROVIDER_ARG, f"provider '{pname}'")

    for _, body in _blocks(_get(doc, "terraform"), 0):
        for (bname,), bbody in _blocks(_get(body, "backend"), 1):
            if bname not in ALLOWED_BACKENDS:
                add(R_BACKEND, f"backend '{bname}' is not allowed (only s3)")
            else:
                check_args(bbody, SOURCE_BACKEND_ARGS, R_BACKEND_ARG, f"backend '{bname}' (must be empty)")
        if _get(body, "cloud") is not None:
            add(R_BACKEND, "cloud block is not allowed (only an s3 backend)")
        for rp in (_get(body, "required_providers"),):
            for _, rp_body in _blocks(rp, 0):
                for pname, pval in rp_body.items():
                    if pname == "__is_block__":
                        continue
                    pname = _key(pname)
                    pval = _val(pval)
                    src = _val(_get(pval, "source")) if isinstance(pval, dict) else None
                    if isinstance(pval, dict) and src is None:
                        src = pname
                    elif not isinstance(pval, dict):
                        src = pname  # legacy `name = "version"` form means hashicorp/<name>
                    if not isinstance(src, str) or "${" in src or \
                            _norm_provider_source(src) not in ALLOWED_PROVIDERS:
                        add(R_PROVIDER, f"required provider '{pname}' source {src!r} is not allow-listed")

    for (mname,), body in _blocks(_get(doc, "module"), 1):
        src = _val(_get(body, "source"))
        if not isinstance(src, str) or "${" in src:
            add(R_MODULE_SOURCE, f"module {mname}: source is not a literal local path")
        elif src.startswith(("./", "../")):
            if not _inside(Path(os.path.realpath(file_dir / src)), root_real):
                add(R_MODULE_OUTSIDE, f"module {mname}: local source {src!r} resolves outside the scan root")
        elif modules is None:
            add(R_MODULE_SOURCE, f"module {mname}: source is not a local path (init would fetch it unchecked)")
        elif not modules.is_vendored(file_dir, mname, src):
            add(R_MODULE_SOURCE, f"module {mname}: source {src!r} is not a local path and is not vendored "
                                 f"under {MODULES_CACHE.as_posix()}")
    return out


def _has_s3_backend(doc: dict) -> bool:
    return any(bname == "s3" for _, body in _blocks(_get(doc, "terraform"), 0)
               for (bname,), _b in _blocks(_get(body, "backend"), 1))


def _check_lock(path: Path) -> set[tuple[str, str]]:
    doc = _load(path)
    out = set()
    for key in doc:
        if _key(key) != "provider":
            out.add((R_LOCK, f"unexpected block '{_key(key)}' in lock file"))
    for (addr,), _ in _blocks(_get(doc, "provider"), 1):
        if _norm_provider_source(addr) not in ALLOWED_PROVIDERS:
            out.add((R_LOCK, f"lock file names provider {addr!r}"))
    return out


_INIT_BACKEND_KEYS = frozenset({"version", "serial", "lineage", "backend", "terraform_version"})


def _is_init_backend_metadata(path: Path) -> bool:
    """`.terraform/terraform.tfstate` written by `terraform init` for an s3 backend: no resources,
    backend type s3, and every non-null config key on the backend allow-list."""
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        b = d["backend"]
        return (isinstance(d, dict) and set(d) <= _INIT_BACKEND_KEYS and b.get("type") == "s3"
                and isinstance(b.get("config"), dict)
                and b["config"].get("profile") in (None, "butterfly-state")
                and all(v is None or k in ALLOWED_BACKEND_ARGS for k, v in b["config"].items())
                and set(b) <= {"type", "config", "hash"})
    except Exception:
        return False


_INIT_DIR_ENTRIES = frozenset({"modules", "providers", "plugin_path", "terraform.tfstate"})


def _check_init_dir(root: Path, trusted: Path | None, rel: Any, found: set[Finding]) -> None:
    """Post-init checks on root/.terraform (see the runner contract in the module docstring)."""
    tdir = root / ".terraform"
    if not tdir.exists() and not tdir.is_symlink():
        return
    if tdir.is_symlink() or not tdir.is_dir():
        found.add(Finding(rel(tdir), R_INIT_DIR, ".terraform is not a plain directory"))
        return
    trusted_real = Path(os.path.realpath(trusted)) if trusted is not None else None
    for entry in sorted(os.listdir(tdir)):
        if entry not in _INIT_DIR_ENTRIES:
            found.add(Finding(rel(tdir / entry), R_STATE if ".tfstate" in entry else R_INIT_DIR,
                              "unexpected entry written into .terraform"))
    state = tdir / "terraform.tfstate"
    if (state.exists() or state.is_symlink()) and (state.is_symlink() or not _is_init_backend_metadata(state)):
        found.add(Finding(rel(state), R_STATE, "not s3 backend metadata (resources or other settings)"))
    pdir = tdir / "providers"
    ppath = tdir / "plugin_path"
    if ppath.exists() or ppath.is_symlink():
        try:
            listed = json.loads(ppath.read_text(encoding="utf-8"))
            good = (not ppath.is_symlink() and trusted_real is not None and isinstance(listed, list)
                    and len(listed) == 1 and isinstance(listed[0], str)
                    and Path(os.path.realpath(listed[0])) == trusted_real)
        except Exception:
            good = False
        if not good:
            found.add(Finding(rel(ppath), R_PROVIDER_BINARIES, "plugin_path must list only the trusted plugin dir"))
    elif pdir.exists() or pdir.is_symlink():
        found.add(Finding(rel(pdir), R_PROVIDER_BINARIES, "providers installed without -plugin-dir"))
    if not pdir.exists() and not pdir.is_symlink():
        return
    if pdir.is_symlink():
        found.add(Finding(rel(pdir), R_PROVIDER_BINARIES, "provider directory is a symlink"))
        return
    allowed_prefix = ("registry.terraform.io", "hashicorp", "aws")
    for dirpath, dirnames, filenames in os.walk(pdir, followlinks=False):
        d = Path(dirpath)
        for name in dirnames + filenames:
            p = d / name
            parts = p.relative_to(pdir).parts
            if parts[:len(allowed_prefix)] != allowed_prefix[:len(parts)]:
                found.add(Finding(rel(p), R_PROVIDER_BINARIES, "provider outside the allow-list"))
            elif p.is_symlink():
                target = Path(os.path.realpath(p))
                if trusted_real is None or not (target == trusted_real or trusted_real in target.parents):
                    found.add(Finding(rel(p), R_PROVIDER_BINARIES, "provider symlink not into the trusted plugin dir"))
            elif not p.is_dir() or len(parts) >= 5:
                found.add(Finding(rel(p), R_PROVIDER_BINARIES, "provider package is not a symlink into the trusted plugin dir"))


# ---------------------------------------------------------------- entry points

def _scan(root: Path, initialized: bool, trusted_plugin_dir: Path | None) -> ScanResult:
    root = Path(root)
    found: set[Finding] = set()
    if not root.is_dir():
        return ScanResult(False, (Finding(".", R_ROOT, f"scan root {root.name!r} is not a directory"),))
    root_real = Path(os.path.realpath(root))
    modules = _ModuleCache(root_real) if initialized else None
    count = 0
    root_backend = False

    def rel(p: Path) -> str:
        return p.relative_to(root).as_posix()

    if initialized:
        try:
            _check_init_dir(root, trusted_plugin_dir, rel, found)
        except Exception as exc:
            found.add(Finding(".terraform", R_INIT_DIR, f"could not inspect: {type(exc).__name__}"))

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        for name in dirnames:
            p = d / name
            if name in PLUGIN_DIR_NAMES:
                found.add(Finding(rel(p), R_PLUGIN_DIR, "local provider plugin directory is not allowed"))
            if name == ".terraform" and not (initialized and d == root):
                found.add(Finding(rel(p), R_COMMITTED_TF_DIR, ".terraform directory in the checkout"))
            if p.is_symlink():
                found.add(Finding(rel(p), R_SYMLINK, "symlinked directory in the tree"))
        if not initialized:
            dirnames[:] = [n for n in dirnames if n != ".terraform"]  # rejected whole, not read
        elif d == root / ".terraform":
            dirnames[:] = [n for n in dirnames if n == "modules"]  # the rest is checked above
        dirnames[:] = [n for n in dirnames if not (d / n).is_symlink()]
        for name in filenames:
            p = d / name
            if p.is_symlink():
                found.add(Finding(rel(p), R_SYMLINK, "symlinked file in the tree"))
                continue
            if name.endswith(LEXICAL_SUFFIXES) or name == ".terraform.lock.hcl":
                try:
                    found.update(Finding(rel(p), r, dt) for r, dt in _lexical_file(p))
                except Exception as exc:
                    found.add(Finding(rel(p), R_UNPARSEABLE, f"{type(exc).__name__}"))
            if ".tfstate" in name:
                if not (initialized and d == root / ".terraform" and name == "terraform.tfstate"):
                    found.add(Finding(rel(p), R_STATE, "state file in the checkout"))
                continue
            if name == ".terraform.lock.hcl":
                try:
                    found.update(Finding(rel(p), r, dt) for r, dt in _check_lock(p))
                except Exception as exc:
                    found.add(Finding(rel(p), R_LOCK, f"lock file unreadable: {type(exc).__name__}"))
                continue
            if not (name.endswith(".tf") or name.endswith(".tf.json")):
                continue
            count += 1
            try:
                doc = _load(p)
                results = _analyse(doc, Path(os.path.realpath(d)), root_real, modules)
                if d == root and _has_s3_backend(doc):
                    root_backend = True
            except Exception as exc:  # fail closed: parse errors, odd shapes, recursion limits
                found.add(Finding(rel(p), R_UNPARSEABLE, f"{type(exc).__name__}: {(str(exc).splitlines() or [''])[0][:200]}"))
                continue
            found.update(Finding(rel(p), rule, detail) for rule, detail in results)

    if count == 0:
        found.add(Finding(".", R_ROOT, "no .tf or .tf.json files found under the scan root"))
    elif not root_backend:
        found.add(Finding(".", R_BACKEND_MISSING, 'root module has no explicit backend "s3" block'))
    findings = tuple(sorted(found))
    return ScanResult(ok=not findings, findings=findings)


def scan_source(repo_root: Path) -> ScanResult:
    """Phase 1, on the checkout before `terraform init`. Never raises."""
    try:
        return _scan(repo_root, initialized=False, trusted_plugin_dir=None)
    except Exception as exc:
        return ScanResult(False, (Finding(".", R_UNPARSEABLE, f"scan failed: {type(exc).__name__}"),))


def scan_initialized(root: Path, trusted_plugin_dir: Path | None) -> ScanResult:
    """Phase 3, after `terraform init -plugin-dir=<trusted_plugin_dir> -input=false`. Never raises."""
    try:
        return _scan(root, initialized=True, trusted_plugin_dir=trusted_plugin_dir)
    except Exception as exc:
        return ScanResult(False, (Finding(".", R_UNPARSEABLE, f"scan failed: {type(exc).__name__}"),))


def scan(root: Path, trusted_plugin_dir: Path | None = None) -> ScanResult:
    """Thin wrapper kept for existing callers: the post-init scan (scan_initialized)."""
    return scan_initialized(root, trusted_plugin_dir)
