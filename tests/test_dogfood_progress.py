"""Exercise operator restart paths with shell functions in place of every live adapter."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from minter.runner import RunRefused
from spikes.spike_a import gate


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def dogfood(tmp_path):
    dog = tmp_path / "spikes/dogfood"
    spike = tmp_path / "spikes/spike_a"
    dog.mkdir(parents=True)
    (dog / "tf").mkdir()
    (dog / "tf/terraform.tfstate").touch()
    (spike / "build").mkdir(parents=True)
    (spike / "build/fn.zip").write_text("fixture")
    shutil.copyfile(ROOT / "spikes/dogfood/run_changes.sh", dog / "run_changes.sh")
    (spike / "lib.sh").write_text("""
STATE="$FIXTURE/state"
REPO_ROOT="$FIXTURE"
SPIKE_DIR="$FIXTURE/spikes/spike_a"
ACCOUNT=111122223333
EXEC_ROLE_ARN=fixture
TAG_KEY=key
TAG_VAL=value
REGION=us-east-1
guard_not_root() { :; }
load_ids() { :; }
role_is_spike() { :; }
die() { echo "$*" >&2; exit 1; }
aws() {
  case "$2" in
    get-object-lock-configuration) printf 'Enabled\\tGOVERNANCE\\t35\\n' ;;
    get-bucket-versioning) echo Enabled ;;
    *) return 91 ;;
  esac
}
terraform() {
  shift
  echo "terraform $*" >> "$FIXTURE/calls"
  case "$1" in
    init|state|apply|destroy) return 0 ;;
    plan)
      case " $* " in *" -out="*) return 2 ;; esac
      return "$DRIFT"
      ;;
    *) return 92 ;;
  esac
}
gate() { echo gate >> "$FIXTURE/calls"; }
python3() {
  case "$1" in
    -c) echo fixture-bucket ;;
    */export_dogfood.py) echo export >> "$FIXTURE/calls" ;;
    */changes.py)
      if [ "${!#}" = list ]; then
        echo '01-example apply'
        return "$LIST_RC"
      fi
      ;;
    *) return 93 ;;
  esac
}
""")
    progress = tmp_path / "state/dogfood/progress"
    progress.parent.mkdir(parents=True)
    calls = tmp_path / "calls"
    calls.touch()

    def run(command, *, drift=0, list_rc=0, approve="run-dogfood-changes"):
        env = dict(os.environ, FIXTURE=str(tmp_path), I_APPROVE=approve,
                   DRIFT=str(drift), LIST_RC=str(list_rc))
        env.pop("DOGFOOD_RESET", None)
        return subprocess.run(["bash", str(dog / "run_changes.sh"), command], env=env,
                              capture_output=True, text=True, timeout=10)

    return run, progress, calls


def test_setup_after_destroy_starts_new_progress(dogfood):
    run, progress, calls = dogfood
    progress.write_text("01-example applied\n")
    assert run("setup").returncode == 0
    assert "terraform apply" in calls.read_text()
    assert progress.read_text() == ""
    assert any(f.read_text() == "01-example applied\n" for f in progress.parent.glob("progress.reset-*"))


def test_failed_post_apply_check_is_retried_without_a_second_gate(dogfood):
    run, progress, calls = dogfood
    assert run("run", drift=2).returncode != 0
    assert "01-example applied" in progress.read_text()
    assert run("run", drift=2).returncode != 0
    assert run("run", drift=0).returncode == 0
    assert calls.read_text().splitlines().count("gate") == 1


def test_gated_teardown_requires_the_last_main_drift_check(dogfood):
    run, _, calls = dogfood
    assert run("run", drift=2).returncode != 0
    assert run("teardown-gated").returncode != 0
    assert calls.read_text().splitlines().count("gate") == 1


@pytest.mark.parametrize("command", ["run", "teardown-gated"])
def test_partial_step_list_aborts_before_any_gate(dogfood, command):
    run, progress, calls = dogfood
    progress.write_text("01-example applied\n" if command == "teardown-gated" else "")
    assert run(command, list_rc=1).returncode != 0
    assert "gate" not in calls.read_text().splitlines()


@pytest.mark.parametrize("outcome,code", [("REFUSE", 9), ("UNKNOWN", 9), ("NEEDS-TWO", 5)])
def test_spike_a_requires_the_named_negative_verdict(outcome, code):
    refusal = RunRefused(f"saved plan verdict is {outcome}")
    assert gate._refusal_code(refusal, expect_needs_two=True) == code


def test_spike_a_update_passes_exact_refusal_flag_to_runner(tmp_path):
    spike = ROOT / "spikes/spike_a"
    shutil.copyfile(spike / "03_apply.sh", tmp_path / "03_apply.sh")
    lib = (spike / "lib.sh").read_text()
    # Keep the real shell gate adapter. Replace each external operation before invoking the entry point.
    (tmp_path / "lib.sh").write_text(lib + r'''
STATE="$SPIKE_DIR"
guard_not_root() { :; }
load_ids() { :; }
live_state() { :; }
kind_vars() { :; }
write_claim() { :; }
rec() { :; }
aws() { return 91; }
terraform() {
  case "$2" in plan|show) return 0 ;; *) return 92 ;; esac
}
python3() {
  case "$1" in
    -) echo update:1 ;;
    */gate.py) printf '%s\n' "$@" > "$SPIKE_DIR/gate-args"; return 5 ;;
    *) return 93 ;;
  esac
}
''')
    result = subprocess.run(["bash", str(tmp_path / "03_apply.sh"), "update"],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert "--expect-needs-two" in (tmp_path / "gate-args").read_text().splitlines()


def test_outside_teardown_initialises_terraform_before_destroy(dogfood):
    """Live 2026-11-29 UTC: after CloudShell restarted, /tmp's plugin cache was gone and
    `teardown` (the only step without `tf init`) failed with "Required plugins are not installed"."""
    run, _, calls = dogfood
    r = run("teardown", approve="destroy-dogfood-canaries-outside-butterfly")
    assert r.returncode == 0, r.stderr
    lines = calls.read_text().splitlines()
    assert any(l.startswith("terraform destroy") for l in lines)
    first_destroy = next(i for i, l in enumerate(lines) if l.startswith("terraform destroy"))
    assert any(l.startswith("terraform init") for l in lines[:first_destroy])
