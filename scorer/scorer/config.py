"""Settings. Paths and endpoints come from FEML_* environment variables (systemd Environment=); defaults are the /opt layout.

Numbers that the plan fixes (overlap, index lag, slice, limits, threshold) are constants here, not environment settings,
so a unit file cannot change them silently. The threshold is checked again against expect.json at start.
"""
import os
from dataclasses import dataclass

OVERLAP = 120            # seconds re-read before the checkpoint (late searchable events)
INDEX_LAG = 10           # an event indexed in the last 10 s may not be searchable yet
SLICE = 600              # longest index-time window per search
MIN_SLICE = 10
LATE = 86400             # event time allowance before the window (earliest_time = start - LATE)
AHEAD = 300              # event time allowance after the window (latest_time = end + AHEAD)
TIME_BUDGET = 40         # seconds per run for catch-up windows
MAX_ROWS = 50000         # rows per search; more -> halve the slice
EXPLAIN_CAP = 200        # evidence computations per run
PATH_MAX = 512
QUERY_MAX = 2000
THRESHOLD = 38
REF_LOW = 30
STUCK_AFTER = 3          # consecutive abnormal ends before stopping
INDEX = 'fiveeyes_web'
SOURCETYPE = 'access_combined'


@dataclass
class Config:
    output_path: str
    runlog_path: str
    checkpoint_path: str
    lib_dir: str
    model_path: str
    baseline_path: str
    build_report_path: str
    expect_path: str
    manifest_path: str
    splunk_url: str
    splunk_ca: str
    expected_user: str
    expected_roles: tuple
    explain_cap: int = EXPLAIN_CAP

    @property
    def state_dir(self):
        return os.path.dirname(self.checkpoint_path)


def from_env(env=None):
    e = os.environ if env is None else env
    base = e.get('FEML_BASE', '/opt/fiveeyes-ml')
    roles = tuple(sorted(r for r in e.get('FEML_SPLUNK_ROLES', 'fe_ml_web_reader').split(',') if r))
    return Config(
        output_path=e.get('FEML_OUTPUT_PATH', '/var/log/fiveeyes-ml/web-risk.json'),
        runlog_path=e.get('FEML_RUNLOG_PATH', '/var/log/fiveeyes-ml/runs.json'),
        checkpoint_path=e.get('FEML_CHECKPOINT_PATH', '/var/lib/fiveeyes-ml/checkpoint.json'),
        lib_dir=e.get('FEML_LIB_DIR', os.path.join(base, 'lib')),
        model_path=e.get('FEML_MODEL_PATH', os.path.join(base, 'model', 'm3_final.joblib')),
        baseline_path=e.get('FEML_BASELINE_PATH', os.path.join(base, 'model', 'explain_baseline.json')),
        build_report_path=e.get('FEML_BUILD_REPORT_PATH', os.path.join(base, 'model', 'build_report.json')),
        expect_path=e.get('FEML_EXPECT_PATH', os.path.join(base, 'expect.json')),
        manifest_path=e.get('FEML_MANIFEST_PATH', os.path.join(base, 'MANIFEST.sha256')),
        splunk_url=e.get('FEML_SPLUNK_URL', 'https://127.0.0.1:8089'),
        splunk_ca=e.get('FEML_SPLUNK_CA', '/etc/fiveeyes-ml/splunk-ca.pem'),
        expected_user=e.get('FEML_SPLUNK_USER', 'fe_ml_reader'),
        expected_roles=roles,
        explain_cap=int(e.get('FEML_EXPLAIN_CAP', EXPLAIN_CAP)),
    )
