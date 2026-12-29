import pytest


@pytest.fixture(scope="session")
def spark():
    """Small local Spark session for tests. Skips Spark tests where pyspark is unavailable."""
    pyspark = pytest.importorskip("pyspark")  # noqa: F841
    from pyspark.sql import SparkSession
    s = (SparkSession.builder.master("local[1]").appName("argus-tests")
         .config("spark.sql.session.timeZone", "UTC")
         .config("spark.sql.shuffle.partitions", "1")
         .config("spark.ui.enabled", "false")
         .getOrCreate())
    yield s
    s.stop()
