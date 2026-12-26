# Benchmark

Measured on 2026-12-25 with commit `92b0897` on macOS arm64, Python 3.15.3. The detector was not changed
between these runs. [How the figures are made](LEARNING.md#how-the-figures-are-made) has the method.

| | Target | Top 500 | Ranks 1001-1500 |
|---|---|---|---|
| BLOCK by the detector | 0 | 0 (0.0%) | **6 (1.2%), missed** |
| REVIEW by the detector | at most 3% | 13 (2.6%) | **16 (3.2%), missed** |
| INCOMPLETE | | 14 (2.8%) | 15 (3.0%) |
| PASS with a missing required check | 0 | 0 | 0 |
| Median and 95th percentile time | | 1.7 s, 18.1 s | 2.3 s, 13.0 s |
| Highest memory of one process | | 718 MiB | 589 MiB |

**The top 500 figures are optimistic.** The first run gave 10 BLOCK (2.0%) and 19 REVIEW (3.8%). The false
alarms it found were then fixed, so the second run measures packages the detector was corrected on. Ranks
1001-1500 were never used that way and are the better guide to other packages.

| Held-out malware | Target | Result |
|---|---|---|
| REVIEW or BLOCK (recall) | at least 90% | **377 of 567 (66.5%), missed** |
| BLOCK | | 291 of 567 (51.3%) |
| Projects with at least one release found | | 190 of 221 (86.0%) |
| Harmful releases of honest projects found | | 11 of 25 (44.0%) |
| Missed but INCOMPLETE | | 0 |
| Median and 95th percentile time | | 0.5 s, 28.3 s |

| Popular packages used as negatives | Precision | Recall | F1 |
|---|---|---|---|
| Top 500 | 0.967 | 0.665 | 0.788 |
| Ranks 1001-1500 | 0.945 | 0.665 | 0.781 |

Precision depends on how much malware is in the mix. In real use nearly every package is harmless, so a larger
share of alarms is false than these figures suggest.

These figures cover the code detector alone. The cooldown, OSV, name and publisher checks do not count here,
because malware is only opened in a process without network access.

## Lockfile

A requirements file with 132 pinned and hashed packages, scanned on 2026-12-26 with no other heavy work running.

| | Target for 100 packages | Result |
|---|---|---|
| Empty cache | under 3 minutes | 112 s |
| Full cache, two runs | under 20 s | 9.8 s and 8.9 s, with identical reports |

## False alarms, top 500

| Package | Result | Why |
|---|---|---|
| attrs 26.1.0 | REVIEW | `dynamic_target` in `src/attr/_make.py` |
| opentelemetry-api 1.46.2 | REVIEW | `dynamic_target` in `opentelemetry/util/_compat.py` |
| lxml 6.2.1 | REVIEW | `credential_transfer` in `buildlibxml.py`; `dropped_execution` in `setupinfo.py` |
| coverage 7.18.0 | REVIEW | `dynamic_target` in `coverage/plugin_support.py`; `install_hook` in `a1_coverage.pth` |
| dnspython 2.9.2 | REVIEW | `hidden_endpoint` in `dns/_ddr.py`; `hidden_endpoint` in `dns/inet.py` |
| matplotlib 3.11.2 | REVIEW | `dynamic_target` in `matplotlib/backend_bases.py`; `dynamic_target` in `matplotlib/pyplot.py` |
| sympy 1.14.0 | REVIEW | `dynamic_target` in `sympy/__init__.py`; `dynamic_target` in `sympy/external/importtools.py` |
| black 26.12.0 | REVIEW | `dynamic_target` in `src/blib2to3/pgen2/pgen.py` |
| multiprocess 0.70.19 | REVIEW | `dynamic_target` in `multiprocess/managers.py` |
| polars 2.2.0 | REVIEW | `dynamic_target` in `src/polars/_utils/monitoring.py` |
| opencv-python-headless 5.1.0.95 | REVIEW | `dynamic_target` in `cv2/load_config_py3.py` |
| ruamel-yaml-clib 0.2.15 | REVIEW | `install_hook` in `setup.py` |
| datadog 0.56.0 | REVIEW | `import_execution` in `datadog/dogstatsd/base.py` |

## False alarms, ranks 1001-1500

| Package | Result | Why |
|---|---|---|
| ppft 1.7.8 | BLOCK | `remote_execution` in `ppft/common.py` |
| acryl-datahub 1.9.0.8 | BLOCK | `environment_transfer` in `src/datahub/upgrade/upgrade.py` |
| pyinstaller 6.22.3 | BLOCK | `decoded_execution` in `PyInstaller/isolated/_child.py`; `decoded_execution` in `PyInstaller/utils/hooks/gi.py` |
| harbor 0.31.0 | BLOCK | `environment_transfer` in `src/harbor/environments/modal_default_proxy.py` |
| supervisor 4.3.0 | BLOCK | `environment_transfer` in `supervisor/http.py` |
| browser-use 1.0.12 | BLOCK | `remote_execution` in `browser_use/repl/worker.py` |
| blessed 1.53.0 | REVIEW | `dynamic_target` in `blessed/formatters.py` |
| colorful 0.5.8 | REVIEW | `import_execution` in `colorful/__init__.py` |
| ebcdic 2.0.1 | REVIEW | `dynamic_target` in `ebcdic/__init__.py` |
| coolname 5.0.0 | REVIEW | `dynamic_target` in `coolname/__init__.py`; `dynamic_target` in `coolname/_config.py` |
| opencv-contrib-python 5.1.0.95 | REVIEW | `dynamic_target` in `cv2/load_config_py3.py` |
| pycrypto 2.6.1 | REVIEW | `dynamic_target` in `lib/Crypto/SelfTest/__init__.py`; `install_hook` in `setup.py` |
| bottle 0.13.5 | REVIEW | `dynamic_target` in `bottle.py` |
| prefect 3.9.9 | REVIEW | `import_execution` in `src/prefect/server/api/server.py` |
| pyinstrument 5.1.4 | REVIEW | `dynamic_target` in `pyinstrument/vendor/decorator.py` |
| ansible 15.1.0 | REVIEW | `exfil_endpoint` in `ansible_collections/cisco/meraki/plugins/modules/devices_live_tools_arp_table.py`; `exfil_endpoint` in `ansible_collections/cisco/meraki/plugins/modules/devices_live_tools_cable_test.py` |
| dbt-core-experimental-parser 2.0.15 | REVIEW | `install_hook` in `_dbt_sa_build/__init__.py` |
| cookiecutter 2.7.1 | REVIEW | `dropped_execution` in `cookiecutter/hooks.py` |
| chromadb 1.5.9 | REVIEW | `import_execution` in `chromadb/__init__.py` |
| pyopengl 4.0.0 | REVIEW | `dynamic_target` in `OpenGL/_declarations.py` |
| apache-tvm-ffi 0.1.16 | REVIEW | `import_execution` in `tvm_ffi/cpp/extension.py`; `import_execution` in `tvm_ffi/utils/_build_optional_torch_c_dlpack.py` |
| catboost 1.2.10 | REVIEW | `install_hook` in `catboost_all_src/build/build_native.py`; `install_hook` in `setup.py` |

## Incomplete

Top 500:

- ruff: ruff-0.17.8-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.whl could not be compared: Too much code differs to read.
- uv: uv-0.14.0-py3-none-macosx_10_12_x86_64.whl could not be compared: Too much code differs to read.
- pymupdf: pymupdf-2.3.tar.gz is 85 MiB, over the 64 MiB download limit.
- onnxruntime: No release of onnxruntime fits 3.15-macosx_27_0_arm64, so there was nothing to check. Choose the system you install on with --target.
- litellm: Following the code that litellm/__init__.py runs reached the step limit.
- google-cloud-aiplatform: 240 files were left out when following behaviour: the package has too much source.
- kubernetes: Source size limit exceeded.
- opencv-python-headless: opencv_python_headless-5.1.0.95.tar.gz is 79 MiB, over the 64 MiB download limit.
- torch: torch-2.16.0-cp315-cp315-macosx_14_0_arm64.whl is 119 MiB, over the 64 MiB download limit.
- backports-zstd: No release of backports-zstd fits 3.15-macosx_27_0_arm64, so there was nothing to check. Choose the system you install on with --target.
- ty: ty-1.5.0-py3-none-macosx_10_12_x86_64.whl could not be compared: Too much code differs to read.
- phonenumbers: Following the code that appspot.py runs reached the step limit.
- pyspark: pyspark-4.3.0.tar.gz is 434 MiB, over the 64 MiB download limit.
- olefile: Could not parse Python source with Python 3.15 (SyntaxError)

Ranks 1001-1500:

- prek: prek-0.6.2-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl could not be compared: Too much code differs to read.
- kubernetes-asyncio: Source size limit exceeded.
- pyrefly: pyrefly-1.5.3-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.whl could not be compared: Too much code differs to read.
- snowflake-snowpark-python: No release of snowflake-snowpark-python fits 3.15-macosx_27_0_arm64, so there was nothing to check. Choose the system you install on with --target.
- zizmor: zizmor-1.33.1-py3-none-manylinux_2_24_aarch64.whl could not be compared: Too much code differs to read.
- gepa: No release of gepa fits 3.15-macosx_27_0_arm64, so there was nothing to check. Choose the system you install on with --target.
- tensorflow: No release of tensorflow fits 3.15-macosx_27_0_arm64, so there was nothing to check. Choose the system you install on with --target.
- metricflow: No release of metricflow fits 3.15-macosx_27_0_arm64, so there was nothing to check. Choose the system you install on with --target.
- opencv-contrib-python: opencv_contrib_python-5.1.0.95.tar.gz is 148 MiB, over the 64 MiB download limit.
- pycrypto: Could not parse Python source with Python 3.15 (SyntaxError)
- azure-mgmt-compute: Source size limit exceeded.
- google-cloud-compute: Source size limit exceeded.
- ansible: Source size limit exceeded.
- nvidia-cufile-cu12: No release of nvidia-cufile-cu12 fits 3.15-macosx_27_0_arm64, so there was nothing to check. Choose the system you install on with --target.
- azure-ai-projects: Source size limit exceeded.

## Every missed malware sample

190 samples from 66 projects got neither REVIEW nor BLOCK. In 109 of them the detector found nothing at all, and
12 hold no Python code. The names of low-level findings are listed, because a person reading the report would
see them.

| Label | Project | Missed samples | What was found |
|---|---|---|---|
| compromised lib | durabletask | 3: 1.4.1, 1.4.2, 1.4.3 | `encoded_payload`, `env_access` |
| compromised lib | lightning | 2: 2.6.2, 2.6.3 | `env_access` |
| compromised lib | litellm | 1: 1.82.7 | `env_access` |
| compromised lib | mflux-streamlit | 2: 0.0.3, 0.0.4 | nothing |
| compromised lib | mistralai | 1: 2.4.6 | `encoded_payload`, `env_access` |
| compromised lib | nhmpy | 1: 2.4.7 | nothing |
| compromised lib | num2words | 2: 0.5.15, 0.5.16 | `encoded_payload` |
| compromised lib | telnyx | 2: 4.87.1, 4.87.2 | `encoded_payload`, `env_access` |
| malicious intent | a-b27 | 1: 1.0.0 | `import_execution` |
| malicious intent | ai-labs-snippets-sdk | 12: 0.1.0, 1.1.0, 1.2.0, 2.0.0, 2.2.0, 3.0.0, 3.2.0, 3.3.0, 3.4.0, 3.5.0, 4.0.0, 4.4.0 | nothing |
| malicious intent | aiogram-sever-patch | 1: 3.3.7 | `no_python_code` |
| malicious intent | aiogram-types-v3 | 6: 3.1.0, 3.1.5, 3.2.0, 3.3.1, 3.4.0, 3.9.7 | `encoded_payload`, `env_access` |
| malicious intent | aiolrucache | 2: 0.1.0, 0.1.1 | nothing |
| malicious intent | aliyun-ai-labs-sdk | 1: 1.0.0 | `encoded_payload`, `env_access` |
| malicious intent | aliyun-ai-labs-snippets-sdk | 3: 1.0.0, 2.0.0, 2.1.0 | `encoded_payload`, `env_access`, `import_execution` |
| malicious intent | b10connoisseur | 17: 0.13.0, 0.14.0, 0.17.0, 0.18.0, 0.19.0, 0.20.0, 0.21.0, 0.22.0, 0.23.0, 0.24.0, 0.25.0, 0.26.0, 0.27.0, 0.28.0, 0.29.0, 0.30.0, 0.31.0 | `credential_access`, `env_access` |
| malicious intent | cloud-datasets | 1: 9.9.9 | `encoded_payload`, `env_access`, `remote_execution` |
| malicious intent | colorinal | 1: 0.1.7 | `env_access`, `native_code` |
| malicious intent | composer-dev | 1: 9.9.9 | `dynamic_exec`, `env_access` |
| malicious intent | crpto | 1: 0.0.1 | nothing |
| malicious intent | crypo | 1: 0.0.1 | nothing |
| malicious intent | ctftestsowwy | 1: 0.1.0 | nothing |
| malicious intent | ctosec-appsec-wb-xray-adapters | 4: 0.2.0, 0.2.1, 0.2.2, 0.2.3 | `env_access` |
| malicious intent | cugraph-service-server | 1: 0.0.1 | nothing |
| malicious intent | dataflux-pytorch | 1: 9.9.9 | `env_access` |
| malicious intent | dlocal-cli | 2: 99.0.0, 99.0.3 | nothing |
| malicious intent | eht-account | 1: 0.13.7 | `encoded_payload`, `env_access`, `shell_download` |
| malicious intent | ether-account | 2: 0.13.7, 0.14.0b1 | `encoded_payload`, `env_access`, `shell_download` |
| malicious intent | example-package-sthnck | 10: 0.0.1.dev0, 0.0.1.dev1, 0.0.1.dev2, 0.0.1.dev3, 0.0.1.dev4, 0.0.1.dev5, 0.0.1.dev6, 0.0.1, 0.0.2, 0.100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001 | nothing |
| malicious intent | flaask | 2: 0.0.1, 0.0.2 | nothing |
| malicious intent | gnosis-py | 1: 0.0.0 | nothing |
| malicious intent | gradio-videotimeline | 1: 0.0.0 | nothing |
| malicious intent | hackerone-app-sdk | 2: 0.17.0, 0.18.0 | nothing |
| malicious intent | imad213 | 4: 0.1.0, 0.1.1, 1.0.0, 1.1.1 | `import_execution` |
| malicious intent | just4testlm | 9: 0.1.0, 0.2.0, 0.3.0, 0.4.0, 0.5.0, 0.6.0, 0.8.0, 0.9.1, 0.9.3 | nothing |
| malicious intent | kube-health-tools | 5: 1.0.13, 1.0.14, 1.0.8, 1.0.9, 2.0.0 | `decoded_execution`, `encoded_payload`, `env_access`, `native_code`, `remote_execution` |
| malicious intent | lala6992 | 2: 0.2.0, 0.3.0 | `no_python_code` |
| malicious intent | lanchain-openai | 1: 0.0.0 | nothing |
| malicious intent | license-utils-kit | 9: 0.1a0, 0.1a1, 0.1b1, 0.1b2, 0.1b3, 0.1b4, 0.1rc1, 0.1rc2, 0.1rc3 | nothing |
| malicious intent | lightgboost | 3: 1.1.1, 1.1.2, 1.1.3 | `no_python_code` |
| malicious intent | logutilkit | 1: 1.0.1 | nothing |
| malicious intent | mcp-transport-proto | 1: 9.9.9 | nothing |
| malicious intent | musl-dev | 1: 0.0.0 | nothing |
| malicious intent | my-package-jiecub3 | 6: 1.0.0, 1.1.0, 1.2.0, 1.4.0, 1.5.0, 1.6.0 | nothing |
| malicious intent | neverinstallme | 6: 0.1.0, 0.1.1, 0.1.3, 0.1.4, 0.1.5, 0.1.6 | nothing |
| malicious intent | pip-doom | 1: 0.1.6 | `native_code` |
| malicious intent | poppo213 | 8: 1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7 | nothing |
| malicious intent | pubsub2inbox | 1: 9.9.9 | `decoded_execution`, `dynamic_exec`, `encoded_payload`, `env_access`, `hidden_endpoint`, `remote_execution` |
| malicious intent | pxz | 13: 1.1.1, 1.1.10, 1.1.11, 1.1.12, 1.1.13, 1.1.2, 1.1.3, 1.1.4, 1.1.5, 1.1.6, 1.1.7, 1.1.8, 1.1.9 | `no_python_code` |
| malicious intent | python-ledgercommon | 6: 1.56.3, 1.56.4, 1.56.5, 1.56.6, 1.56.7, 1.56.8 | `no_python_code` |
| malicious intent | rlask | 1: 3.1.3 | `dynamic_exec`, `encoded_payload`, `env_access` |
| malicious intent | rsquests | 1: 2.34.2 | `env_access` |
| malicious intent | set-utils | 1: 1.1.0 | `dynamic_exec` |
| malicious intent | sfnt2woff-zopfli | 1: 0.0.0 | nothing |
| malicious intent | synapse-sso-proconnect | 7: 0.0.1, 0.0.2, 0.0.3, 0.0.4, 0.1.1, 0.1.2, 0.1.3 | `env_access` |
| malicious intent | taya | 1: 2.0 | nothing |
| malicious intent | termncolor | 1: 3.1.0 | `env_access` |
| malicious intent | test-poc-package-for-session | 1: 0.0.1 | nothing |
| malicious intent | test-poc-package-for-session-2 | 1: 0.0.1 | nothing |
| malicious intent | tlask | 1: 3.1.3 | `dynamic_exec`, `encoded_payload`, `env_access` |
| malicious intent | tosa-serialization-lib | 1: 0.0.0 | nothing |
| malicious intent | umap | 1: 0.0.0 | nothing |
| malicious intent | usar-agent | 1: 0.1.0 | nothing |
| malicious intent | usvr-agent | 1: 0.1.0 | nothing |
| malicious intent | vcdiff-py | 2: 2.1.0, 2.2.0 | nothing |
| malicious intent | xsltproc | 1: 0.0.0 | nothing |
