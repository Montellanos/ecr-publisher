import pytest

from ecr_publisher import project
from ecr_publisher.errors import PublisherError


def add(root, folder, content="FROM x\n"):
    d = root / folder
    d.mkdir(parents=True)
    (d / "Dockerfile").write_text(content, encoding="utf-8")
    return d


def names(images):
    return [f"{i.name}:{i.tag}" for i in images]


@pytest.mark.parametrize("start", [".", "docs", "docs/images", "docs/images/go/runtime",
                                   "docs/images/go/runtime/1.27"])
def test_same_name_from_any_folder(tmp_path, start):
    add(tmp_path, "docs/images/go/runtime/1.27")
    assert names(project.discover(tmp_path / start)) == ["go-runtime:1.27"]


def test_without_images_folder_uses_given_path(tmp_path):
    add(tmp_path, "nginx/1.30")
    assert names(project.discover(tmp_path)) == ["nginx:1.30"]


def test_ignores_dependencies_and_hidden_folders(tmp_path):
    add(tmp_path, "images/app/1")
    add(tmp_path, "images/app/1/node_modules/dep/2")
    add(tmp_path, ".git/x/3")
    assert names(project.discover(tmp_path)) == ["app:1"]


def test_only(tmp_path):
    add(tmp_path, "images/a/1")
    add(tmp_path, "images/b/1")
    assert names(project.discover(tmp_path, ["b"])) == ["b:1"]
    with pytest.raises(PublisherError, match="zzz"):
        project.discover(tmp_path, ["b", "zzz"])


@pytest.mark.parametrize("folder", ["images", "images/app"])
def test_missing_version_folder(tmp_path, folder):
    add(tmp_path, folder)
    with pytest.raises(PublisherError, match="estructura"):
        project.discover(tmp_path)


def test_name_collision(tmp_path):
    add(tmp_path, "images/go/runtime/1")
    add(tmp_path, "images/go-runtime/1")
    with pytest.raises(PublisherError, match="misma imagen"):
        project.discover(tmp_path)


def test_empty_folder(tmp_path):
    with pytest.raises(PublisherError):
        project.discover(tmp_path)


def test_catalog_data(tmp_path):
    d = add(tmp_path, "images/app/1", 'FROM x\nLABEL version="1"\nLABEL description="Áéí"\n')
    (d.parent / "README.md").write_text("Qué hace", encoding="utf-8")
    (d.parent / "logo.png").write_bytes(b"\x89PNG")
    [image] = project.discover(tmp_path)
    assert project.catalog_data(image) == {
        "description": "Áéí", "aboutText": "Qué hace", "logoImageBlob": b"\x89PNG"}
