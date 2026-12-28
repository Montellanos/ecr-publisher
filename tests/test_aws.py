import base64
from datetime import datetime

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from ecr_publisher import aws


@pytest.fixture
def ecr():
    client = aws.ecr_client(boto3.Session(aws_access_key_id="x", aws_secret_access_key="y"))
    with Stubber(client) as stub:
        yield client, stub


def test_always_uses_us_east_1(ecr):
    assert ecr[0].meta.region_name == "us-east-1"


def test_find_repository(ecr):
    client, stub = ecr
    stub.add_response("describe_repositories",
                      {"repositories": [{"repositoryUri": "public.ecr.aws/abc/app"}]},
                      {"repositoryNames": ["app"]})
    assert aws.find_repository(client, "app") == "public.ecr.aws/abc/app"


def test_missing_repository_is_none(ecr):
    client, stub = ecr
    stub.add_client_error("describe_repositories", "RepositoryNotFoundException")
    assert aws.find_repository(client, "app") is None


def test_access_denied_is_not_confused_with_missing(ecr):
    client, stub = ecr
    stub.add_client_error("describe_repositories", "AccessDeniedException")
    with pytest.raises(ClientError):
        aws.find_repository(client, "app")


def test_docker_login_keeps_colons_in_password(ecr):
    client, stub = ecr
    token = base64.b64encode(b"AWS:pa:ss").decode()
    stub.add_response("get_authorization_token", {"authorizationData": {
        "authorizationToken": token, "expiresAt": datetime(2030, 1, 1)}})
    assert aws.get_docker_login(client) == ("AWS", "pa:ss")


def test_tag_exists(ecr):
    client, stub = ecr
    stub.add_response("describe_images", {"imageDetails": []})
    stub.add_client_error("describe_images", "ImageNotFoundException")
    stub.add_client_error("describe_images", "AccessDeniedException")
    assert aws.tag_exists(client, "app", "1") is True
    assert aws.tag_exists(client, "app", "2") is False
    with pytest.raises(ClientError):
        aws.tag_exists(client, "app", "3")


def test_catalog_keeps_fields_not_defined_locally(ecr):
    client, stub = ecr
    stub.add_response("get_repository_catalog_data", {"catalogData": {
        "description": "vieja", "usageText": "uso", "architectures": ["ARM 64"],
        "logoUrl": "https://x", "marketplaceCertified": False}})
    stub.add_response("put_repository_catalog_data", {}, {"repositoryName": "app", "catalogData": {
        "description": "nueva", "usageText": "uso",
        "architectures": ["ARM 64", "x86-64"], "operatingSystems": ["Linux"]}})
    aws.update_catalog(client, "app", {"description": "nueva"}, "linux/amd64")
    stub.assert_no_pending_responses()


def test_catalog_for_a_new_repository(ecr):
    client, stub = ecr
    stub.add_client_error("get_repository_catalog_data", "RepositoryCatalogDataNotFoundException")
    stub.add_response("put_repository_catalog_data", {}, {"repositoryName": "app", "catalogData": {
        "architectures": ["x86-64"], "operatingSystems": ["Linux"]}})
    aws.update_catalog(client, "app", {}, "linux/amd64")
    stub.assert_no_pending_responses()


def test_aws_login_profiles_are_supported():
    """Los perfiles creados con `aws login` necesitan boto3[crt]."""
    from botocore.compat import HAS_CRT

    assert HAS_CRT
