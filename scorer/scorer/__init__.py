"""FIVE_EYES AI web risk scorer, stage 1 (record only, no alert, no display).

Reads fiveeyes_web access lines by index time, scores them with the locked final M3 (models/j4/m3_final.joblib, threshold 38)
through the locked feature code (j2_common.py), and appends one JSON line per event. See
~/fe-notes/AI실시간연동_계획_20261124.md (chapters 5-6 and the section "팀장 결정 11/24").
"""
SCHEMA_RECORD = 'fe-ml-webrisk/1'
SCHEMA_RUN = 'fe-ml-run/1'
