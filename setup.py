import pathlib
from setuptools import find_packages, setup

here = pathlib.Path(__file__).parent.resolve()
long_description = (here / "README.md").read_text(encoding="utf-8")

with open(here / "requirements.txt", encoding="utf-8") as f:
    install_requires = [
        line.strip() for line in f if line.strip() and not line.startswith("#")
    ]

setup(
    name="omni-scraper",
    version="1.1.0",
    description=(
        "OPSEC-disciplined Leak Intelligence, Brand Protection & OSINT Platform "
        "with Web Console, REST API v1, SSE Streaming, Hybrid RAG AI Analyst, "
        "and fail-closed Tor crawling"
    ),
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/lawaleladipo/omni-scraper",
    author="Olawale Oladipo",
    author_email="lawaleladipo@gmail.com",
    license="MIT",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    include_package_data=True,
    package_data={
        "omni_scraper": [
            "web/templates/*.html",
            "web/static/*",
        ]
    },
    python_requires=">=3.10",
    install_requires=install_requires,
    extras_require={
        "dev": [
            "pytest>=7.0.0",
            "pytest-asyncio>=0.21.0",
            "pytest-cov>=4.0.0",
            "flake8>=6.0.0",
        ]
    },
    entry_points={
        "console_scripts": [
            "omni-scraper=omni_scraper.cli:cli",
        ]
    },
)
