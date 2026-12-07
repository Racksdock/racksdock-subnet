import json

import pytest

from racksdock_subnet.validator.suite import parsers as P


def test_real_world_format_samples():
    nccl = """# nThread 1 nGpus 8 minBytes 1024 maxBytes 8589934592 step: 2(factor) warmup iters: 5 iters: 20 agg iters: 1 validation: 1 graph: 0
#
#       size         count      type   redop    root     time   algbw   busbw #wrong     time   algbw   busbw #wrong
#        (B)    (elements)                               (us)  (GB/s)  (GB/s)            (us)  (GB/s)  (GB/s)
        1024           256     float     sum      -1    18.52    0.06    0.10      0    18.11    0.06    0.10      0
  1073741824     268435456     float     sum      -1  2543.1  422.21  738.87      0  2540.9  422.58  739.52      0
# Out of bounds values : 0 OK
# Avg bus bandwidth    : 369.485
"""
    n = P.parse_nccl_tests(nccl)
    assert n["busbw_1gb"] == 738.87 and n["wrong"] == 0 and n["avg_busbw_gbps"] == 369.485
    dcgm = json.dumps({"DCGM GPU Diagnostic": {"test_categories": [{"category": "Deployment", "tests": [{"name": "Denylist", "results": [{"gpu_ids": "0,1", "status": "Pass"}]}]},
                                                                   {"category": "Hardware", "tests": [{"name": "Memory", "results": [{"gpu_id": "0", "status": "Pass"}, {"gpu_id": "1", "status": "Fail", "warnings": ["x"]}]}]}]}})
    d = P.parse_dcgm_diag(dcgm)
    assert d["failed"] == ["memory"] and "denylist" in d["ran"]
    stream = "Function    Best Rate MB/s  Avg time     Min time     Max time\nCopy:          412345.6     0.0405       0.0391       0.0421\nTriad:         423456.7     0.0590       0.0570       0.0612\n"
    assert P.parse_stream(stream)["triad_gbps"] == pytest.approx(423.4567)
    pci = P.parse_nvidia_smi_csv("0, NVIDIA B300, 1650001234, 0x2B0010DE, 99.00.00.00.01, 278528, 1400.00\n", ["index", "name", "serial", "pci_device_id", "vbios", "memory_total_mib", "power_limit_w"])
    assert pci[0]["pci_device_id"] == "0x2B0010DE"


def test_topo_counts_only_gpu_columns():
    """An HGX matrix lists NICs beside the GPUs; their PIX/NODE/SYS cells must not count as non-NVLink GPU pairs (first real B300)."""
    header = "        " + "  ".join(f"GPU{i}" for i in range(8)) + "  NIC0  NIC1  NIC2  NIC3  NIC4  CPU Affinity  NUMA Affinity  GPU NUMA ID\n"
    rows = []
    for i in range(8):
        cells = ["X" if j == i else "NV18" for j in range(8)] + ["PIX" if i % 2 == 0 else "NODE", "SYS", "SYS", "NODE", "SYS", "0-55", "0", "N/A"]
        rows.append(f"GPU{i}    " + "  ".join(cells) + "\n")
    legend = "\nLegend:\n\n  X    = Self\n  SYS  = Connection traversing PCIe as well as the SMP interconnect\n  NV#  = Connection traversing a bonded set of # NVLinks\n"
    t = P.parse_topo(header + "".join(rows) + legend, expected_gpus=8)
    assert t == {"gpus": 8, "nvlink_pairs": 56, "non_nvlink_pairs": 0, "full_nvlink": True}
    # a node whose GPUs are joined over PCIe only is not fully NVLinked
    rows_pcie = [f"GPU{i}    " + "  ".join("X" if j == i else "SYS" for j in range(8)) + "  0-127  0  N/A\n" for i in range(8)]
    assert P.parse_topo(header + "".join(rows_pcie), expected_gpus=8)["full_nvlink"] is False


def test_topo_real_b300_hgx_output_with_ansi_header():
    """The first real B300 printed an ANSI-underlined header and five NIC columns: 56 NVLink pairs, nothing else."""
    from pathlib import Path

    out = (Path(__file__).parent / "fixtures" / "topo_b300_hgx.txt").read_text()
    assert "\x1b[4m" in out
    assert P.parse_topo(out, expected_gpus=8) == {"gpus": 8, "nvlink_pairs": 56, "non_nvlink_pairs": 0, "full_nvlink": True}
