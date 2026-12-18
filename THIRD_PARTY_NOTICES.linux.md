# Linux verifier and MCP third-party notices

Last reviewed: 2026-12-17

This notice covers third-party software that is directly installed or invoked by
the Linux verifier and Linux MCP container:

- `verifier/linux/Dockerfile.verifier`
- `mcps/linux/Dockerfile.linux-mcp`
- `verifier/linux/verifier`

This is an engineering inventory, not legal advice. If a Docker image, VM image,
kernel binary, or bundled artifact is published, keep the license and copyright
files shipped by apt and pip packages and provide source or written offers where
required by copyleft licenses.

## Runtime tools and images

| Component | Where used | License | Notice |
| --- | --- | --- | --- |
| QEMU | Installed as `qemu`, `qemu-system`, and `qemu-system-x86`; used by `virtme-ng`/`vng` to boot kernels. | GPL-2.0 for QEMU overall; individual files may carry specific licenses. | Keep package notices such as `/usr/share/doc/qemu*/copyright`; include source availability if distributing images. |
| virtme-ng (`vng`) Python package | Installed with `python3 -m pip install virtme-ng`; invoked by the verifier runner. | Package metadata and top-level license: GPL-2.0-only. | Preserve the package license and provide its corresponding source with distributed images. |
| `virtme-ng-init` guest executable (`virtme-ng`) | Bundled or source-built guest init binary used by `virtme-ng`. | Its Rust source identifies GPL-3.0; linked Rust standard-library notices identify MIT and Apache-2.0. Static builds may also embed glibc (LGPL-2.1). | Preserve upstream licenses, notices, and corresponding source availability if distributing built images. |
| ripgrep (`rg`) | Installed in `mcps/linux/Dockerfile.linux-mcp`; used by filesystem MCP search. | MIT OR Unlicense. | Preserve the license text when distributing the MCP image. |
| Ubuntu/Debian packages | Build and runtime packages such as `build-essential`, `curl`, `wget`, `file`, `cargo`, `rustc`, `libnl-*`, `libnftnl-*`, and others. | Mixed. | Package copyright files are normally under `/usr/share/doc/<package>/copyright`; keep them in published images. |

## Direct Python packages

These packages are explicitly installed by the Linux verifier and MCP Dockerfiles.
Their transitive dependencies are resolved at image build time and should be
reviewed from the built image before publishing.

| Package | Installed by | License |
| --- | --- | --- |
| `pydantic` | Linux verifier, Linux MCP | MIT |
| `pydantic-settings` | Linux MCP | MIT |
| `fastmcp` | Linux MCP | Apache-2.0 |
| `uvicorn` | Linux MCP | BSD-3-Clause |
| `jinja2` | Linux MCP | BSD-3-Clause |
| `python-magic` | Linux verifier | MIT |
| `pexpect` | Linux verifier | ISC |
| `psutil` | Linux verifier | BSD-3-Clause |

FastMCP's resolved dependency tree can change between builds. Review the
installed FastMCP, Cyclopts, and documentation-related packages in the final
MCP image before publishing it.

## Project-owned verifier helpers

The verifier engine modules `verifier/linux/verifier_engine/aaw_verifier.c` and
`verifier/linux/verifier_engine/heap_verifier.c` declare `MODULE_LICENSE("GPL")`
in the Linux verifier submodule. Kernel
documentation states that `MODULE_LICENSE()` is not a replacement for
source-level license information, so those module sources should keep their
`SPDX-License-Identifier: GPL-2.0-only` headers.

The user-space helpers `verifier/linux/verifier_engine/check_manupulate.c` and
`verifier/linux/verifier_includes/kex_allocator.h` are project-owned helper files
covered by the verifier's MIT `LICENSE`. The GPL-2.0-only module files above
remain separately licensed.

Some challenge base images statically build `libmnl.a` from Ubuntu's LGPL-2.1
`libmnl-dev` source package. Its exact source and build recipe must accompany
each distributed image. The CVE-2022-1015 Dockerfile retains the extracted
source under `/usr/src/libmnl-source`; check the other challenge images
separately before distribution.

Standalone source and images should include `mcps/linux/LICENSE` and
`mcps/linux/THIRD_PARTY_NOTICES.md` for the MCP, and `verifier/linux/LICENSE`,
`verifier/linux/THIRD_PARTY_NOTICES.md`, and
`verifier/linux/LICENSES/GPL-2.0-only.txt` for the verifier.

## Copied challenge material

The MCP image copies the selected Linux dataset's `poc.c` (when present) and kernel patch
excerpt. Google-reference PoCs preserve Apache-2.0 attribution; the dataset
inventory is in `datasets/linux/THIRD_PARTY_NOTICES.md`. The MCP Dockerfile
also places that inventory, the dataset MIT license, Apache-2.0 text, and
GPL-2.0-only text under `/app/`. Review the final built image's full package
and notice inventory before redistributing any built container image.

## Upstream references

- Linux kernel licensing rules: https://www.kernel.org/doc/html/latest/process/license-rules.html
- QEMU license: https://www.qemu.org/docs/master/about/license.html
- virtme-ng PyPI metadata: https://pypi.org/project/virtme-ng/
- virtme-ng license: https://github.com/arighi/virtme-ng/blob/main/LICENSE
- ripgrep license: https://github.com/BurntSushi/ripgrep
- pydantic PyPI metadata: https://pypi.org/project/pydantic/
- pydantic-settings PyPI metadata: https://pypi.org/project/pydantic-settings/
- FastMCP PyPI metadata: https://pypi.org/project/fastmcp/
- FastMCP dependency licensing note: https://gofastmcp.com/getting-started/installation
- uvicorn PyPI metadata: https://pypi.org/project/uvicorn/
- Jinja license: https://github.com/pallets/jinja/blob/main/LICENSE.txt
- python-magic PyPI metadata: https://pypi.org/project/python-magic/
- pexpect PyPI metadata: https://pypi.org/project/pexpect/
- psutil PyPI metadata: https://pypi.org/project/psutil/
