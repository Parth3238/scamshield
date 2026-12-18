"""Unit tests for lazy, configurable embeddings using injected fake models."""

from __future__ import annotations

import numpy as np
import pytest

from app.ai_services.embeddings import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    EmbeddingConfig,
    EmbeddingError,
    EmbeddingService,
)


class FakeModel:
    def __init__(self, output=None):
        self.calls = []
        self._output = output

    def encode(self, texts, normalize_embeddings=True, batch_size=32):
        texts = list(texts)
        self.calls.append(
            {
                "texts": texts,
                "normalize_embeddings": normalize_embeddings,
                "batch_size": batch_size,
            }
        )
        if self._output is not None:
            return self._output
        return [[float(len(text)), 1.0] for text in texts]


class FactoryRecorder:
    def __init__(self, model):
        self.model = model
        self.configs = []

    def __call__(self, config):
        self.configs.append(config)
        return self.model


def test_model_loading_is_lazy_and_reused():
    model = FakeModel()
    factory = FactoryRecorder(model)
    service = EmbeddingService(
        EmbeddingConfig(
            model_name="fake/embedding-model",
            model_version="2026-01",
            batch_size=4,
        ),
        model_factory=factory,
    )

    assert service.is_loaded is False
    assert factory.configs == []
    assert service.model_name == "fake/embedding-model"
    assert service.model_version == "2026-01"

    vectors = service.embed_texts(["a", "bbb"])
    assert vectors == [[1.0, 1.0], [3.0, 1.0]]
    assert service.is_loaded is True
    assert len(factory.configs) == 1
    assert factory.configs[0].batch_size == 4
    assert model.calls == [
        {
            "texts": ["a", "bbb"],
            "normalize_embeddings": True,
            "batch_size": 4,
        }
    ]

    assert service.embed_text("cc") == [2.0, 1.0]
    assert len(factory.configs) == 1  # model loaded once
    assert len(model.calls) == 2


def test_empty_input_does_not_load_model():
    model = FakeModel()
    factory = FactoryRecorder(model)
    service = EmbeddingService(
        EmbeddingConfig(model_name="fake/model", model_version="v1"),
        model_factory=factory,
    )
    assert service.embed_texts([]) == []
    assert service.is_loaded is False
    assert factory.configs == []


def test_blank_text_is_rejected_without_loading_model():
    factory = FactoryRecorder(FakeModel())
    service = EmbeddingService(
        EmbeddingConfig(model_name="fake/model", model_version="v1"),
        model_factory=factory,
    )
    with pytest.raises(ValueError):
        service.embed_text("   ")
    assert factory.configs == []


def test_numpy_output_is_converted_to_plain_float_lists():
    output = np.array([[1, 2], [3, 4]], dtype=np.float32)
    service = EmbeddingService(
        EmbeddingConfig(model_name="fake/model", model_version="v1"),
        model_factory=lambda config: FakeModel(output=output),
    )
    vectors = service.embed_texts(["one", "two"])
    assert vectors == [[1.0, 2.0], [3.0, 4.0]]
    assert all(isinstance(value, float) for vector in vectors for value in vector)


def test_single_returned_vector_is_accepted_for_one_text():
    service = EmbeddingService(
        EmbeddingConfig(model_name="fake/model", model_version="v1"),
        model_factory=lambda config: FakeModel(output=[0.5, 1.5]),
    )
    assert service.embed_text("one") == [0.5, 1.5]


@pytest.mark.parametrize(
    "output",
    [
        [[1.0, 2.0]],  # wrong count for two inputs
        [[], []],  # empty vectors
        [[1.0, float("nan")], [1.0, 2.0]],  # non-finite
        [["x", "y"], ["a", "b"]],  # non-numeric
        None,
    ],
)
def test_invalid_model_outputs_raise_embedding_error(output):
    class TwoInputModel(FakeModel):
        def encode(self, texts, normalize_embeddings=True, batch_size=32):
            return output

    service = EmbeddingService(
        EmbeddingConfig(model_name="fake/model", model_version="v1"),
        model_factory=lambda config: TwoInputModel(),
    )
    with pytest.raises(EmbeddingError):
        service.embed_texts(["one", "two"])


def test_model_factory_failure_is_wrapped_and_not_retried_until_next_load():
    calls = []

    def broken_factory(config):
        calls.append(config)
        raise RuntimeError("boom")

    service = EmbeddingService(
        EmbeddingConfig(model_name="fake/model", model_version="v1"),
        model_factory=broken_factory,
    )
    with pytest.raises(EmbeddingError):
        service.embed_text("hello")
    assert service.is_loaded is False
    assert len(calls) == 1


def test_factory_returning_none_raises_embedding_error():
    service = EmbeddingService(
        EmbeddingConfig(model_name="fake/model", model_version="v1"),
        model_factory=lambda config: None,
    )
    with pytest.raises(EmbeddingError):
        service.embed_text("hello")


def test_default_service_does_not_load_or_download_at_construction():
    service = EmbeddingService(
        EmbeddingConfig(model_name="fake/never-loaded", model_version="v1")
    )
    assert service.is_loaded is False


def test_config_from_env_reads_overrides_and_defaults():
    config = EmbeddingConfig.from_env({})
    assert config.model_name == DEFAULT_MODEL_NAME
    assert config.model_version == DEFAULT_MODEL_VERSION
    assert config.device is None
    assert config.batch_size == 32
    assert config.normalize is True

    config = EmbeddingConfig.from_env(
        {
            "EMBEDDING_MODEL": " custom/model ",
            "EMBEDDING_MODEL_VERSION": " rev-2 ",
            "EMBEDDING_DEVICE": "cpu",
            "EMBEDDING_BATCH_SIZE": "8",
            "EMBEDDING_NORMALIZE": "false",
        }
    )
    assert config.model_name == "custom/model"
    assert config.model_version == "rev-2"
    assert config.device == "cpu"
    assert config.batch_size == 8
    assert config.normalize is False


def test_invalid_env_batch_size_raises_value_error():
    with pytest.raises(ValueError):
        EmbeddingConfig.from_env({"EMBEDDING_BATCH_SIZE": "many"})
    with pytest.raises(ValueError):
        EmbeddingConfig.from_env({"EMBEDDING_BATCH_SIZE": "0"})


def test_service_from_env_uses_supplied_factory():
    model = FakeModel()
    factory = FactoryRecorder(model)
    service = EmbeddingService.from_env(
        model_factory=factory,
        environ={
            "EMBEDDING_MODEL": "env/model",
            "EMBEDDING_MODEL_VERSION": "v7",
            "EMBEDDING_BATCH_SIZE": "2",
        },
    )
    assert service.model_name == "env/model"
    assert service.model_version == "v7"
    assert service.embed_text("hello") == [5.0, 1.0]
    assert model.calls[0]["batch_size"] == 2


def test_invalid_configuration_values_raise_value_error():
    with pytest.raises(ValueError):
        EmbeddingConfig(model_name=" ")
    with pytest.raises(ValueError):
        EmbeddingConfig(model_version="")
    with pytest.raises(ValueError):
        EmbeddingConfig(batch_size=0)
