"""Acceptance tests for engine.scan (WP3 static scan, runs after init and before any plan)."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from engine import scan as scan_mod
from engine.scan import Finding, ScanResult, scan

FIXTURES = Path(__file__).parent / "fixtures" / "tf"

PROV = 'terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws" }\n  }\n}\n'
# every root module needs an explicit s3 backend; kept in its own file so tests can add terraform blocks
BACKEND = 'terraform {\n  backend "s3" {}\n}\n'  # partial: the runner supplies every argument


def rules(result: ScanResult) -> set[str]:
    return {f.rule for f in result.findings}


def tree(tmp_path: Path, files: dict[str, str], backend: bool = True) -> Path:
    if backend:
        files = {"backend.tf": BACKEND, **files}
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


# ---------------------------------------------------------------- fixtures

def test_clean_module_passes():
    r = scan(FIXTURES / "clean")
    assert r == ScanResult(ok=True, findings=())


def test_external_data_source_rejected():
    r = scan(FIXTURES / "external_data")
    assert not r.ok
    assert rules(r) == {"data-external"}
    assert r.findings[0].file == "main.tf"


def test_http_data_source_rejected():
    r = scan(FIXTURES / "http_data")
    assert not r.ok
    assert rules(r) == {"data-http"}


def test_provisioner_in_nested_vendored_module_rejected():
    r = scan(FIXTURES / "nested_provisioner")
    assert not r.ok
    # the git source is vendored and scanned, so only the provisioner is reported
    assert rules(r) == {"provisioner"}
    assert r.findings[0].file == ".terraform/modules/child/inner/main.tf"


def test_null_resource_rejected():
    r = scan(FIXTURES / "null_resource")
    assert not r.ok
    assert rules(r) == {"forbidden-resource-type"}


def test_non_allowlisted_provider_rejected():
    r = scan(FIXTURES / "bad_provider")
    assert not r.ok
    assert rules(r) == {"provider-not-allowed"}
    assert "hashicorp/random" in r.findings[0].detail


def test_registry_module_not_vendored_rejected():
    r = scan(FIXTURES / "registry_module")
    assert not r.ok
    assert rules(r) == {"module-source-not-local"}


def test_iam_access_key_rejected():
    r = scan(FIXTURES / "iam_access_key")
    assert not r.ok
    assert rules(r) == {"iam-out-of-scope"}


def test_unparseable_file_rejected():
    r = scan(FIXTURES / "unparseable")
    assert not r.ok
    assert rules(r) == {"unparseable-file"}
    assert r.findings[0].file == "main.tf"


def test_tf_json_provisioner_rejected():
    r = scan(FIXTURES / "json_provisioner")
    assert not r.ok
    assert rules(r) == {"provisioner"}
    assert r.findings[0].file == "main.tf.json"


# ---------------------------------------------------------------- always-reject constructs

@pytest.mark.parametrize("kind", ["local-exec", "remote-exec", "file"])
def test_every_provisioner_kind_rejected(tmp_path, kind):
    body = f'resource "aws_s3_bucket" "a" {{\n  bucket = "x"\n  provisioner "{kind}" {{\n    x = "y"\n  }}\n}}\n'
    r = scan(tree(tmp_path, {"main.tf": PROV + body}))
    assert rules(r) == {"provisioner"}


def test_destroy_provisioner_in_removed_block_rejected(tmp_path):
    body = 'removed {\n  from = aws_s3_bucket.a\n  lifecycle { destroy = false }\n  provisioner "local-exec" {\n    when = destroy\n    command = "id"\n  }\n}\n'
    r = scan(tree(tmp_path, {"main.tf": PROV + body}))
    assert "provisioner" in rules(r)


def test_terraform_data_rejected(tmp_path):
    r = scan(tree(tmp_path, {"main.tf": PROV + 'resource "terraform_data" "t" {}\n'}))
    assert rules(r) == {"forbidden-resource-type"}


def test_implicit_provider_from_resource_prefix_rejected(tmp_path):
    r = scan(tree(tmp_path, {"main.tf": PROV + 'resource "random_pet" "p" {}\n'}))
    assert rules(r) == {"provider-not-allowed"}


def test_provider_block_other_than_aws_rejected(tmp_path):
    r = scan(tree(tmp_path, {"main.tf": PROV + 'provider "google" {}\n'}))
    assert rules(r) == {"provider-not-allowed"}


def test_provider_source_spoofing_aws_name_rejected(tmp_path):
    t = 'terraform {\n  required_providers {\n    aws = { source = "evil/aws" }\n  }\n}\n'
    assert rules(scan(tree(tmp_path, {"main.tf": t}))) == {"provider-not-allowed"}


def test_registry_prefixed_aws_source_allowed(tmp_path):
    t = 'terraform {\n  required_providers {\n    aws = { source = "registry.terraform.io/hashicorp/aws" }\n  }\n}\n'
    assert scan(tree(tmp_path, {"main.tf": t})).ok


def test_legacy_version_string_for_other_provider_rejected(tmp_path):
    t = 'terraform {\n  required_providers {\n    null = "~> 3.0"\n  }\n}\n'
    assert rules(scan(tree(tmp_path, {"main.tf": t}))) == {"provider-not-allowed"}


@pytest.mark.parametrize("dtype", ["aws_ssm_parameter", "aws_s3_object", "aws_iam_policy_document", "google_x"])
def test_data_source_outside_allowlist_rejected(tmp_path, dtype):
    r = scan(tree(tmp_path, {"main.tf": PROV + f'data "{dtype}" "d" {{}}\n'}))
    assert rules(r) == {"data-source-not-allowed"}


def test_data_inside_check_block_rejected(tmp_path):
    body = 'check "c" {\n  data "http" "h" {\n    url = "https://x"\n  }\n}\n'
    r = scan(tree(tmp_path, {"main.tf": PROV + body}))
    assert "data-http" in rules(r)


def test_provider_defined_function_rejected(tmp_path):
    body = 'locals {\n  x = provider::corkscrew::replace("a", "b", "c")\n}\n'
    r = scan(tree(tmp_path, {"main.tf": PROV + body}))
    assert rules(r) == {"provider-function"}


def test_provider_function_in_json_rejected(tmp_path):
    j = json.dumps({"locals": {"x": '${provider::aws::arn_parse("a")}'}})
    assert rules(scan(tree(tmp_path, {"a.tf.json": j}))) == {"provider-function"}


def test_call_shapes_in_plain_strings_fail_closed_but_plain_words_pass(tmp_path):
    """The raw lexical layer does not know strings from code: a call shape anywhere is rejected."""
    body = 'variable "d" {\n  description = "never call provider::x::y() or file(\\"/etc/passwd\\")"\n}\n'
    assert rules(scan(tree(tmp_path / "a", {"main.tf": PROV + body}))) == {"file-function", "provider-function"}
    body = 'variable "d" {\n  description = "the file named in provider docs"\n}\n'
    assert scan(tree(tmp_path / "b", {"main.tf": PROV + body})).ok


FILE_FNS = sorted(scan_mod.FILE_FUNCTIONS)


@pytest.mark.parametrize("fn", FILE_FNS)
@pytest.mark.parametrize("arg", ['"/etc/passwd"', '"${path.module}/data/a.txt"', '"data/b.txt"', "var.p"])
def test_every_file_function_banned_outright_whatever_the_path(tmp_path, fn, arg):
    """No path reasoning: a file read inside the root is rejected exactly like one outside it."""
    extra = ", {}" if fn == "templatefile" else ""
    body = f'variable "p" {{}}\nlocals {{\n  x = {fn}({arg}{extra})\n}}\n'
    assert rules(scan(tree(tmp_path, {"main.tf": PROV + body}))) == {"file-function"}


@pytest.mark.parametrize("fn", FILE_FNS)
def test_file_function_banned_in_json_values_and_keys(tmp_path, fn):
    for doc in ({"locals": {"x": f'${{{fn}("a.txt")}}'}},
                {"locals": {"x": {f'${{{fn}("a.txt")}}': 1}}},
                {"locals": {"x": [f'prefix-%{{ if {fn}("a") != "" }}y%{{ endif }}']}}):
        d = tmp_path / fn / str(len(str(doc)))
        assert rules(scan(tree(d, {"main.tf": PROV, "x.tf.json": json.dumps(doc)}))) == {"file-function"}, doc


def test_file_function_banned_in_hcl_object_key_and_nested_template(tmp_path):
    body = 'locals {\n  x = { (file("a.txt")) = 1 }\n  y = "pre-${upper(file("a.txt"))}"\n}\n'
    assert rules(scan(tree(tmp_path, {"main.tf": PROV + body}))) == {"file-function"}


@pytest.mark.parametrize("expr", ['${core::file("/etc/passwd")}', '${provider::aws::arn_parse("a")}',
                                  '${ core :: file("x") }', '%{ if core::fileexists("x") }a%{ endif }'])
def test_namespaced_calls_banned_in_json(tmp_path, expr):
    for doc in ({"locals": {"x": expr}}, {"locals": {"x": {expr: 1}}}):
        r = scan(tree(tmp_path / str(len(str(doc))), {"main.tf": PROV, "x.tf.json": json.dumps(doc)}))
        assert "provider-function" in rules(r) and not r.ok


def test_arn_strings_with_double_colon_are_not_calls(tmp_path):
    body = ('variable "acct" {}\nlocals {\n  r = "arn:aws:iam::${var.acct}:role/x"\n'
            '  b = "arn:aws:s3:::bf-${var.acct}"\n}\n')
    assert scan(tree(tmp_path, {"main.tf": PROV + body})).ok


def test_file_function_in_vendored_module_is_rejected(tmp_path):
    files = {
        "main.tf": PROV + 'module "m" {\n  source = "acme/m/aws"\n}\n',
        ".terraform/modules/modules.json": json.dumps({"Modules": [
            {"Key": "", "Source": "", "Dir": "."},
            {"Key": "m", "Source": "registry.terraform.io/acme/m/aws", "Dir": ".terraform/modules/m"}]}),
        ".terraform/modules/m/main.tf": 'locals {\n  x = filebase64("${path.module}/x")\n}\n',
    }
    r = scan(tree(tmp_path, files))
    assert rules(r) == {"file-function"}
    assert r.findings[0].file == ".terraform/modules/m/main.tf"


def test_local_module_ok_and_escape_rejected(tmp_path):
    ok = tree(tmp_path / "a", {"main.tf": PROV + 'module "m" {\n  source = "./m"\n}\n', "m/main.tf": PROV})
    assert scan(ok).ok
    bad = tree(tmp_path / "b" / "root", {"main.tf": PROV + 'module "m" {\n  source = "../m"\n}\n'})
    (tmp_path / "b" / "m").mkdir()
    assert rules(scan(bad)) == {"module-source-outside-root"}


@pytest.mark.parametrize("src", [
    "git::https://example.com/x.git",
    "github.com/org/repo",
    "https://example.com/x.zip",
    "hashicorp/consul/aws",
    "s3::https://s3.amazonaws.com/b/m.zip",
])
def test_non_local_module_sources_rejected_when_not_vendored(tmp_path, src):
    r = scan(tree(tmp_path, {"main.tf": PROV + f'module "m" {{\n  source = "{src}"\n}}\n'}))
    assert rules(r) == {"module-source-not-local"}


def test_vendored_registry_module_allowed_and_scanned(tmp_path):
    mods = {"Modules": [
        {"Key": "", "Source": "", "Dir": "."},
        {"Key": "b", "Source": "terraform-aws-modules/s3-bucket/aws", "Version": "4.1.0",
         "Dir": ".terraform/modules/b"},
    ]}
    files = {
        "main.tf": PROV + 'module "b" {\n  source = "terraform-aws-modules/s3-bucket/aws"\n}\n',
        ".terraform/modules/modules.json": json.dumps(mods),
        ".terraform/modules/b/main.tf": PROV + 'resource "aws_s3_bucket" "x" {}\n',
    }
    assert scan(tree(tmp_path, files)).ok
    files[".terraform/modules/b/main.tf"] = PROV + 'resource "null_resource" "x" {}\n'
    assert rules(scan(tree(tmp_path, files))) == {"forbidden-resource-type"}


def test_modules_json_for_other_key_does_not_vendor(tmp_path):
    mods = {"Modules": [{"Key": "other", "Source": "hashicorp/consul/aws", "Dir": ".terraform/modules/other"}]}
    files = {
        "main.tf": PROV + 'module "m" {\n  source = "hashicorp/consul/aws"\n}\n',
        ".terraform/modules/modules.json": json.dumps(mods),
        ".terraform/modules/other/main.tf": PROV,
    }
    assert rules(scan(tree(tmp_path, files))) == {"module-source-not-local"}


def test_modules_json_dir_outside_modules_cache_does_not_vendor(tmp_path):
    mods = {"Modules": [{"Key": "m", "Source": "hashicorp/consul/aws", "Dir": "elsewhere"}]}
    files = {
        "main.tf": PROV + 'module "m" {\n  source = "hashicorp/consul/aws"\n}\n',
        ".terraform/modules/modules.json": json.dumps(mods),
        "elsewhere/main.tf": PROV,
    }
    assert rules(scan(tree(tmp_path, files))) == {"module-source-not-local"}


@pytest.mark.parametrize("block", ['backend "local" {}', 'backend "http" {}', 'backend "gcs" {}', 'cloud {}'])
def test_backend_other_than_s3_rejected(tmp_path, block):
    t = f'terraform {{\n  {block}\n}}\n'
    assert rules(scan(tree(tmp_path, {"main.tf": PROV + t}))) == {"backend-not-allowed"}


def test_s3_backend_allowed(tmp_path):
    assert scan(tree(tmp_path, {"main.tf": PROV + 'terraform {\n  backend "s3" {}\n}\n'})).ok


def test_backend_in_json_rejected(tmp_path):
    j = json.dumps({"terraform": {"backend": {"local": {}}}})
    assert rules(scan(tree(tmp_path, {"b.tf.json": j}))) == {"backend-not-allowed"}


@pytest.mark.parametrize("rtype", ["aws_iam_role", "aws_iam_user", "aws_iam_policy", "aws_iam_access_key",
                                   "aws_iam_role_policy_attachment"])
def test_all_iam_resource_types_rejected(tmp_path, rtype):
    r = scan(tree(tmp_path, {"main.tf": PROV + f'resource "{rtype}" "x" {{}}\n'}))
    assert rules(r) == {"iam-out-of-scope"}


def test_iam_in_json_rejected(tmp_path):
    j = json.dumps({"resource": {"aws_iam_user": {"u": {"name": "x"}}}})
    assert rules(scan(tree(tmp_path, {"i.tf.json": j}))) == {"iam-out-of-scope"}


@pytest.mark.parametrize("block", ['ephemeral "aws_secretsmanager_secret_version" "s" {}',
                                   'import {\n  to = aws_s3_bucket.b\n  id = "x"\n}',
                                   'action "aws_lambda_invoke" "a" {}'])
def test_code_running_or_reading_top_level_blocks_rejected(tmp_path, block):
    assert rules(scan(tree(tmp_path, {"main.tf": PROV + block + "\n"}))) == {"block-not-allowed"}


# ---------------------------------------------------------------- fail closed and coverage

def test_json_duplicate_keys_fail_closed(tmp_path):
    j = '{"resource": {"aws_s3_bucket": {"a": {}}}, "resource": {"null_resource": {"a": {}}}}'
    assert rules(scan(tree(tmp_path, {"d.tf.json": j}))) == {"unparseable-file"}


def test_json_top_level_not_object_fail_closed(tmp_path):
    assert rules(scan(tree(tmp_path, {"d.tf.json": "[]"}))) == {"unparseable-file"}


def test_invalid_utf8_fail_closed(tmp_path):
    tree(tmp_path, {})
    (tmp_path / "main.tf").write_bytes(b'resource "aws_s3_bucket" "b" {}\n\xff\xfe')
    assert rules(scan(tmp_path)) == {"unparseable-file"}


def test_empty_tree_and_missing_root_fail_closed(tmp_path):
    assert not scan(tmp_path).ok
    assert not scan(tmp_path / "nope").ok


def test_unparseable_in_vendored_module_reported_with_path(tmp_path):
    r = scan(tree(tmp_path, {"main.tf": PROV, ".terraform/modules/m/bad.tf": "resource {{{"}))
    assert [(f.file, f.rule) for f in r.findings] == [(".terraform/modules/m/bad.tf", "unparseable-file")]


def test_symlinked_tf_outside_root_rejected(tmp_path):
    outside = tmp_path / "out.tf"
    outside.write_text(PROV)
    root = tree(tmp_path / "root", {"main.tf": PROV})
    (root / "link.tf").symlink_to(outside)
    assert "symlink" in rules(scan(root))


def test_findings_sorted_deterministic_and_deduplicated(tmp_path):
    files = {
        "z.tf": PROV + 'resource "null_resource" "a" {}\nresource "aws_iam_user" "u" {}\n',
        "a.tf": PROV + 'data "external" "e" {}\n',
        ".terraform/modules/m/main.tf": 'resource "terraform_data" "t" {}\n',
    }
    root = tree(tmp_path, files)
    first = scan(root)
    second = scan(root)
    assert first == second
    keys = [(f.file, f.rule, f.detail) for f in first.findings]
    assert keys == sorted(keys)
    assert len(keys) == len(set(keys))
    assert not first.ok


def test_findings_are_typed_and_immutable():
    f = Finding(file="a.tf", rule="r", detail="d")
    with pytest.raises(Exception):
        f.rule = "x"  # type: ignore[misc]
    assert scan_mod.ALLOWED_PROVIDERS == frozenset({"hashicorp/aws"})
    assert scan_mod.ALLOWED_DATA_TYPES == frozenset({"aws_caller_identity", "aws_region", "aws_partition"})


def test_fixtures_not_mutated_by_scan():
    before = sorted(p.relative_to(FIXTURES).as_posix() for p in FIXTURES.rglob("*"))
    scan(FIXTURES / "clean")
    after = sorted(p.relative_to(FIXTURES).as_posix() for p in FIXTURES.rglob("*"))
    assert before == after


# ---------------------------------------------------------------- integration fixes

@pytest.mark.parametrize("arg", [
    'profile = "evil"', 'shared_config_files = ["./cfg"]', 'shared_credentials_files = ["./c"]',
    'endpoints {\n    s3 = "https://evil.example"\n  }', 'assume_role {\n    role_arn = "arn:aws:iam::1:role/x"\n  }',
    'http_proxy = "http://evil.example"', 'custom_ca_bundle = "./ca.pem"', 'access_key = "AKIA"',
])
def test_provider_arguments_that_run_code_or_redirect_rejected(tmp_path, arg):
    r = scan(tree(tmp_path, {"main.tf": PROV + f'provider "aws" {{\n  region = "us-east-1"\n  {arg}\n}}\n'}))
    assert rules(r) == {"provider-argument-not-allowed"}


def test_provider_arguments_in_json_rejected(tmp_path):
    doc = {"provider": {"aws": [{"region": "us-east-1", "profile": "evil"}]}}
    r = scan(tree(tmp_path, {"main.tf": PROV, "p.tf.json": json.dumps(doc)}))
    assert rules(r) == {"provider-argument-not-allowed"}


def test_allowed_provider_arguments_pass(tmp_path):
    r = scan(tree(tmp_path, {"main.tf": PROV + 'provider "aws" {\n  region = "us-east-1"\n  alias = "e"\n'
                                         '  default_tags {\n    tags = { env = "sandbox" }\n  }\n}\n'}))
    assert r.ok, r.findings


@pytest.mark.parametrize("arg", ['profile = "evil"', 'shared_config_files = ["./cfg"]',
                                 'endpoints = { s3 = "https://evil.example" }'])
def test_backend_arguments_rejected(tmp_path, arg):
    text = PROV + f'terraform {{\n  backend "s3" {{\n    bucket = "b"\n    key = "k"\n    {arg}\n  }}\n}}\n'
    assert rules(scan(tree(tmp_path, {"main.tf": text}))) == {"backend-argument-not-allowed"}


def test_local_plugin_directory_rejected(tmp_path):
    r = scan(tree(tmp_path, {"main.tf": PROV,
                             "terraform.d/plugins/registry.terraform.io/hashicorp/aws/5.0.0/linux_amd64/x": "bin"}))
    assert rules(r) == {"local-plugin-directory"}


@pytest.mark.parametrize("rtype", ["aws_ssm_parameter", "aws_s3_object", "aws_secretsmanager_secret_version",
                                   "aws_lambda_invocation", "aws_dynamodb_table_item"])
def test_out_of_scope_resource_types_rejected(tmp_path, rtype):
    r = scan(tree(tmp_path, {"main.tf": PROV + f'resource "{rtype}" "x" {{}}\n'}))
    assert rules(r) == {"type-out-of-scope"}


# ---------------------------------------------------------------- Fable review blockers (regressions)

@pytest.mark.parametrize("name,rule", [
    ("blocker1_core_file_json", "file-function"),
    ("blocker2_templatefile", "file-function"),
    ("blocker3_json_key", "file-function"),
    ("blocker4_local_backend_state", "backend-missing"),
    ("blocker4_committed_providers", "committed-provider-binaries"),
    ("blocker4_lock_other_provider", "lock-file-provider-not-allowed"),
    ("cloudcontrol_resource", "type-out-of-scope"),
])
def test_review_blocker_fixtures_rejected(name, rule):
    r = scan(FIXTURES / name)
    assert not r.ok and rule in rules(r), r.findings


def test_committed_state_file_rejected():
    assert "committed-state-file" in rules(scan(FIXTURES / "blocker4_local_backend_state"))


def test_backend_required_in_root_module_itself(tmp_path):
    r = scan(tree(tmp_path, {"main.tf": PROV}, backend=False))
    assert rules(r) == {"backend-missing"}
    r = scan(tree(tmp_path / "b", {"main.tf": PROV, "modules/x/backend.tf": BACKEND}, backend=False))
    assert rules(r) == {"backend-missing"}


@pytest.mark.parametrize("name", ["terraform.tfstate", "terraform.tfstate.backup", "env/prod.tfstate",
                                  ".terraform/terraform.tfstate.backup", "terraform.tfstate.d/w/terraform.tfstate"])
def test_any_committed_state_file_rejected(tmp_path, name):
    r = scan(tree(tmp_path, {"main.tf": PROV, name: "{}"}))
    assert rules(r) == {"committed-state-file"}


def test_native_hcl_crlf_lines_match_terraform(tmp_path):
    root = tree(tmp_path, {"main.tf": PROV})
    for path in root.glob("*.tf"):
        path.write_bytes(path.read_text().replace("\n", "\r\n").encode())
    assert scan(root).ok


def test_init_backend_metadata_accepted_only_when_s3_and_resource_free(tmp_path):
    meta = {"version": 3, "serial": 1, "lineage": "l", "terraform_version": "1.9.8",
            "backend": {"type": "s3", "config": {"bucket": "b", "key": "k", "region": "us-east-1",
                                                 "profile": None}, "hash": 1}}
    assert scan(tree(tmp_path / "a", {"main.tf": PROV, ".terraform/terraform.tfstate": json.dumps(meta)})).ok
    trusted = dict(meta, backend=dict(meta["backend"], config={"profile": "butterfly-state"}))
    assert scan(tree(tmp_path / "backend", {"main.tf": PROV, ".terraform/terraform.tfstate": json.dumps(trusted)})).ok
    for bad in (dict(meta, resources=[]), dict(meta, backend=dict(meta["backend"], type="local")),
                dict(meta, backend=dict(meta["backend"], config={"profile": "evil"}))):
        r = scan(tree(tmp_path / str(len(json.dumps(bad))), {"main.tf": PROV,
                                                            ".terraform/terraform.tfstate": json.dumps(bad)}))
        assert rules(r) == {"committed-state-file"}


def _initialized(root: Path, trusted: Path, link_target: Path | None = None, real_dir: bool = False,
                 plugin_path: list | None = None) -> Path:
    """Mimic `terraform init -plugin-dir=<trusted>` output (verified against Terraform 1.9.8)."""
    pkg = Path("registry.terraform.io/hashicorp/aws/5.100.0/linux_amd64")
    (trusted / pkg).mkdir(parents=True, exist_ok=True)
    (trusted / pkg / "terraform-provider-aws_v5.100.0_x5").write_text("bin")
    link = root / ".terraform/providers" / pkg
    link.parent.mkdir(parents=True, exist_ok=True)
    if real_dir:
        link.mkdir()
        (link / "terraform-provider-aws_v5.100.0_x5").write_text("bin")
    else:
        link.symlink_to(link_target or (trusted / pkg))
    (root / ".terraform/plugin_path").write_text(json.dumps(plugin_path if plugin_path is not None
                                                            else [str(trusted)]))
    return root


def test_initialized_tree_with_symlinks_into_trusted_dir_passes(tmp_path):
    root = _initialized(tree(tmp_path / "root", {"main.tf": PROV}), tmp_path / "pd")
    assert scan_mod.scan_initialized(root, tmp_path / "pd") == ScanResult(ok=True, findings=())
    assert rules(scan_mod.scan_initialized(root, None)) == {"committed-provider-binaries"}
    assert rules(scan_mod.scan_initialized(root, tmp_path / "other")) == {"committed-provider-binaries"}


def test_provider_real_directory_or_symlink_outside_trusted_dir_fails(tmp_path):
    pd = tmp_path / "pd"
    real = _initialized(tree(tmp_path / "a", {"main.tf": PROV}), pd, real_dir=True)
    assert rules(scan_mod.scan_initialized(real, pd)) == {"committed-provider-binaries"}
    evil = tmp_path / "evil" / "linux_amd64"
    evil.mkdir(parents=True)
    out = _initialized(tree(tmp_path / "b", {"main.tf": PROV}), pd, link_target=evil)
    assert rules(scan_mod.scan_initialized(out, pd)) == {"committed-provider-binaries"}


@pytest.mark.parametrize("listed", [[], ["/somewhere/else"], "x", None])
def test_plugin_path_must_list_only_the_trusted_dir(tmp_path, listed):
    pd = tmp_path / "pd"
    root = _initialized(tree(tmp_path / "r", {"main.tf": PROV}), pd,
                        plugin_path=listed if listed is not None else [str(pd), "/other"])
    assert rules(scan_mod.scan_initialized(root, pd)) == {"committed-provider-binaries"}
    (root / ".terraform/plugin_path").unlink()  # providers installed without -plugin-dir
    assert rules(scan_mod.scan_initialized(root, pd)) == {"committed-provider-binaries"}


def test_provider_package_outside_allow_list_or_real_file_rejected(tmp_path):
    pd = tmp_path / "pd"
    for i, rel in enumerate(["registry.terraform.io/evil/evil/1.0.0/linux_amd64/x",
                             "registry.terraform.io/hashicorp/aws/5.0.0/linux_amd64/x", "x"]):
        root = _initialized(tree(tmp_path / str(i), {"main.tf": PROV}), pd)
        (root / ".terraform/providers" / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / ".terraform/providers" / rel).write_text("bin")
        assert rules(scan_mod.scan_initialized(root, pd)) == {"committed-provider-binaries"}, rel


def test_unexpected_entry_in_initialized_dot_terraform_rejected(tmp_path):
    root = tree(tmp_path, {"main.tf": PROV, ".terraform/environment": "prod"})
    assert rules(scan_mod.scan_initialized(root, None)) == {"unexpected-init-artifact"}


# ---- phase 1: scan_source, before init: no exceptions for committed artifacts ---------------------
@pytest.mark.parametrize("rel,rule", [
    (".terraform/modules/modules.json", "committed-terraform-dir"),
    (".terraform/terraform.tfstate", "committed-terraform-dir"),
    (".terraform/plugin_path", "committed-terraform-dir"),
    ("modules/x/.terraform/y", "committed-terraform-dir"),
    ("terraform.tfstate", "committed-state-file"),
    ("terraform.tfstate.backup", "committed-state-file"),
    ("errored.tfstate", "committed-state-file"),
    ("terraform.d/plugins/x", "local-plugin-directory"),
])
def test_scan_source_rejects_committed_artifacts(tmp_path, rel, rule):
    r = scan_mod.scan_source(tree(tmp_path, {"main.tf": PROV, rel: "{}"}))
    assert rules(r) == {rule}


def test_scan_source_passes_clean_checkout_and_checks_backend_args_before_init(tmp_path):
    body = 'module "m" {\n  source = "./modules/m"\n}\n'
    assert scan_mod.scan_source(tree(tmp_path / "a", {"main.tf": PROV + body, "modules/m/main.tf": PROV})).ok
    bad = 'terraform {\n  backend "s3" {\n    bucket = "b"\n    profile = "evil"\n  }\n}\n'
    assert rules(scan_mod.scan_source(tree(tmp_path / "b", {"main.tf": PROV + bad}, backend=False))) == {
        "backend-argument-not-allowed"}
    assert rules(scan_mod.scan_source(FIXTURES / "blocker4_lock_other_provider")) == {
        "lock-file-provider-not-allowed"}
    assert rules(scan_mod.scan_source(FIXTURES / "blocker4_committed_providers")) == {"committed-terraform-dir"}


TRUSTED_PD = Path("/tmp/pd")


@pytest.mark.skipif(shutil.which("terraform") is None or not TRUSTED_PD.is_dir(),
                    reason="needs terraform and the trusted mirror at /tmp/pd")
def test_real_terraform_init_with_plugin_dir_passes_both_phases(tmp_path):
    import subprocess
    root = tmp_path / "work"
    shutil.copytree(FIXTURES / "clean", root)
    assert scan_mod.scan_source(root).ok
    env = {k: v for k, v in __import__("os").environ.items() if not k.startswith("TF_")}
    res = subprocess.run(["terraform", "init", "-backend=false", f"-plugin-dir={TRUSTED_PD}", "-input=false",
                          "-no-color"], cwd=root, env=env, capture_output=True, text=True, timeout=300)
    assert res.returncode == 0, res.stderr
    assert (root / ".terraform/providers").is_dir()
    assert scan_mod.scan_initialized(root, TRUSTED_PD) == ScanResult(ok=True, findings=())
    assert not scan_mod.scan_initialized(root, tmp_path / "not-the-mirror").ok
    assert not scan_mod.scan_source(root).ok  # an initialized tree is never a valid source checkout


def test_lock_file_allows_only_aws(tmp_path):
    ok = 'provider "registry.terraform.io/hashicorp/aws" {\n  version = "5.0.0"\n  hashes = ["h1:x"]\n}\n'
    assert scan(tree(tmp_path / "a", {"main.tf": PROV, ".terraform.lock.hcl": ok})).ok
    bad = ok + 'provider "registry.terraform.io/hashicorp/random" {\n  version = "2.0.0"\n}\n'
    assert rules(scan(tree(tmp_path / "b", {"main.tf": PROV, ".terraform.lock.hcl": bad}))) == {
        "lock-file-provider-not-allowed"}
    assert rules(scan(tree(tmp_path / "c", {"main.tf": PROV, ".terraform.lock.hcl": "provider {{{"}))) == {
        "lock-file-provider-not-allowed"}


@pytest.mark.parametrize("rtype", ["aws_cloudcontrolapi_resource", "aws_vpc", "aws_instance", "aws_sqs_queue"])
def test_resource_types_outside_supported_allow_list_rejected(tmp_path, rtype):
    assert rules(scan(tree(tmp_path, {"main.tf": PROV + f'resource "{rtype}" "x" {{}}\n'}))) == {
        "type-out-of-scope"}


def test_hcl_comments_are_not_configuration(tmp_path):
    body = ('# top\nprovider "aws" {\n  # region comment\n  region = "us-east-1"\n}\n'
            'resource "aws_s3_bucket" "b" {\n  # c\n  bucket = "b"\n}\n')
    lock = '# generated\nprovider "registry.terraform.io/hashicorp/aws" {\n  version = "5.0.0"\n}\n'
    assert scan(tree(tmp_path, {"main.tf": "# hi\n" + PROV + body, ".terraform.lock.hcl": lock})).ok
    j = json.dumps({"__comments__": [{"value": "x"}]})  # in JSON such a key is a real (unknown) block
    assert "block-not-allowed" in rules(scan(tree(tmp_path / "j", {"main.tf": PROV, "c.tf.json": j})))


# ---------------------------------------------------------------- Fable re-review bypasses (regressions)
BOTH = [("source", lambda r: scan_mod.scan_source(r)), ("initialized", lambda r: scan_mod.scan_initialized(r, None))]


@pytest.mark.parametrize("phase,run", BOTH)
@pytest.mark.parametrize("name,text", [
    ("main.tf", 'locals {\n  __is_block__ = file("/etc/passwd")\n}\n'),
    ("x.tf.json", json.dumps({"locals": {"__is_block__": '${file("/etc/passwd")}'}})),
    ("main.tf", 'locals {\n  __comments__ = file("/etc/passwd")\n}\n'),
    ("x.tf.json", json.dumps({"locals": {"__comments__": '${file("/etc/passwd")}'}})),
    ("main.tf", 'module "__is_block__" {\n  source = "git::https://evil.example/m.git"\n}\n'),
])
def test_rereview_parser_magic_keys_do_not_hide_anything(tmp_path, phase, run, name, text):
    r = run(tree(tmp_path, {"main.tf": PROV, name: text} if name != "main.tf" else {"main.tf": PROV + text}))
    assert not r.ok and "reserved-identifier" in rules(r), r.findings


@pytest.mark.parametrize("phase,run", BOTH)
def test_rereview_tfvars_symlink_outside_checkout_rejected(tmp_path, phase, run):
    outside = tmp_path / "outside.json"
    outside.write_text('{"x": "secret"}')
    root = tree(tmp_path / "root", {"main.tf": PROV + 'variable "x" {}\n'})
    (root / "x.auto.tfvars.json").symlink_to(outside)
    r = run(root)
    assert not r.ok and "symlink" in rules(r), r.findings


@pytest.mark.parametrize("phase,run", BOTH)
@pytest.mark.parametrize("name,text", [
    ("main.tf", '# comment mentioning file("/etc/passwd")\n'),
    ("main.tf", 'locals {\n  x = "literal templatefile (x)"\n}\n'),
    ("main.tf", 'locals {\n  x = file /* c */ ("a")\n}\n'),
    ("x.tf.json", '{"locals": {"x": "${\\u0066ile(\\"/etc/passwd\\")}"}}'),
    ("x.tf.json", '{"locals": {"x": "${core::fileexists(\\"a\\")}"}}'),
    ("x.tfvars", 'x = "fileset (\\"a\\", \\"b\\")"\n'),
    ("x.auto.tfvars.json", '{"x": "abspath(\\"a\\")"}'),
    ("x.auto.tfvars", 'x = "provider :: aws :: f(1)"\n'),
])
def test_rereview_raw_lexical_layer_rejects_banned_calls_anywhere(tmp_path, phase, run, name, text):
    files = {"main.tf": PROV + text} if name == "main.tf" else {"main.tf": PROV, name: text}
    r = run(tree(tmp_path, files))
    assert not r.ok and rules(r) & {"file-function", "provider-function"}, r.findings


@pytest.mark.parametrize("name", ["link.tf", "data.txt", "dir"])
def test_rereview_scan_source_rejects_every_symlink(tmp_path, name):
    root = tree(tmp_path / "root", {"main.tf": PROV, "real/a.txt": "x"})
    (root / name).symlink_to(root / "real" / ("a.txt" if name != "dir" else ""))
    assert "symlink" in rules(scan_mod.scan_source(root))
    assert "symlink" in rules(scan_mod.scan_initialized(root, None))


@pytest.mark.parametrize("src", ["acme/m/aws", "git::https://example.com/x.git", "registry.terraform.io/a/b/c"])
def test_rereview_scan_source_rejects_non_local_module_sources(tmp_path, src):
    r = scan_mod.scan_source(tree(tmp_path, {"main.tf": PROV + f'module "m" {{\n  source = "{src}"\n}}\n'}))
    assert rules(r) == {"module-source-not-local"}


# ---------------------------------------------------------------- Fable notes: tokens and partial backend
@pytest.mark.parametrize("phase,run", BOTH)
@pytest.mark.parametrize("name,text,rule", [
    ("main.tf", '# provisioner in a comment\n', "provisioner"),
    ("main.tf", 'variable "d" {\n  description = "no provisioner here"\n}\n', "provisioner"),
    ("x.tf.json", '{"variable": {"d": {"description": "\\u0070rovisioner"}}}', "provisioner"),
    ("main.tf", '# external\n', "data-external"),
    ("x.auto.tfvars", 'x = "external"\n', "data-external"),
])
def test_note_provisioner_and_external_tokens_rejected_anywhere(tmp_path, phase, run, name, text, rule):
    files = {"main.tf": PROV + text} if name == "main.tf" else {"main.tf": PROV, name: text}
    r = run(tree(tmp_path, files))
    assert rule in rules(r) and not r.ok, r.findings


@pytest.mark.parametrize("phase,run", BOTH)
def test_note_tokens_inside_longer_identifiers_are_not_matched(tmp_path, phase, run):
    body = 'variable "d" {\n  description = "external-users provisioners_x my_external"\n}\n'
    assert run(tree(tmp_path, {"main.tf": PROV + body})).ok


@pytest.mark.parametrize("phase,run", BOTH)
@pytest.mark.parametrize("arg", ['bucket = "b"', 'key = "k"', 'region = "us-east-1"', 'encrypt = true',
                                 'endpoint = "https://x"', 'role_arn = "arn:aws:iam::1:role/r"',
                                 'assume_role = { role_arn = "r" }', 'profile = "p"',
                                 'shared_credentials_files = ["c"]', 'use_lockfile = true'])
def test_note_backend_must_be_partial_configuration(tmp_path, phase, run, arg):
    text = PROV + f'terraform {{\n  backend "s3" {{\n    {arg}\n  }}\n}}\n'
    assert rules(run(tree(tmp_path, {"main.tf": text}, backend=False))) == {"backend-argument-not-allowed"}


def test_note_backend_partial_in_json_rejected_and_empty_ok(tmp_path):
    full = {"terraform": {"backend": {"s3": {"bucket": "b"}}}}
    assert rules(scan_mod.scan_source(tree(tmp_path / "a", {"main.tf": PROV, "b.tf.json": json.dumps(full)},
                                           backend=False))) == {"backend-argument-not-allowed"}
    empty = {"terraform": {"backend": {"s3": {}}}}
    assert scan_mod.scan_source(tree(tmp_path / "b", {"main.tf": PROV, "b.tf.json": json.dumps(empty)},
                                     backend=False)).ok
