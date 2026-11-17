from omni_scraper.modules.async_scraper import AsyncScraper


def test_async_scraper_creation():
    scraper = AsyncScraper()
    assert scraper is not None
