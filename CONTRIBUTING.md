# Contributing

```bash
git clone https://github.com/zwanski2019/downsync && cd downsync
pip install -e ".[dev]"
pytest          # starts the local lab on free ports, takes about 20 seconds
ruff check src tests
```

New probes go in `src/downsync/probes.py` as a valid/invalid pair that differs in one place, and the
invalid twin must stall a vulnerable back-end without leaving spare bytes. Add a lab mode that the
probe catches and a test in `tests/test_lab_scan.py`.
