# SPDX-FileCopyrightText: 2017 Jc2k <john.carr@unrouted.co.uk>
# SPDX-FileCopyrightText: 2018-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Send downloaded/uplaoded files to S3 (or compatible)
"""

from __future__ import annotations

from configparser import NoOptionError
from typing import Any

from botocore.exceptions import ClientError
from botocore.session import get_session
from twisted.internet import defer, threads
from twisted.logger import Logger

import cowrie.core.output
from cowrie.core.config import CowrieConfig


class Output(cowrie.core.output.Output):
    """
    s3 output
    """

    _log = Logger()

    def start(self) -> None:
        self.bucket = CowrieConfig.get("output_s3", "bucket")
        self.seen: set[str] = set()
        self.session = get_session()

        try:
            if CowrieConfig.get("output_s3", "access_key_id") and CowrieConfig.get(
                "output_s3", "secret_access_key"
            ):
                self.session.set_credentials(
                    CowrieConfig.get("output_s3", "access_key_id"),
                    CowrieConfig.get("output_s3", "secret_access_key"),
                )
        except NoOptionError:
            self._log.info(
                "No AWS credentials found in config - using botocore global settings."
            )

        self.client = self.session.create_client(
            "s3",
            region_name=CowrieConfig.get("output_s3", "region"),
            endpoint_url=CowrieConfig.get("output_s3", "endpoint", fallback=None),
            verify=CowrieConfig.getboolean("output_s3", "verify", fallback=True),
        )

    def stop(self) -> None:
        pass

    def write(self, event: dict[str, Any]) -> None:
        if event["eventid"] in (
            "cowrie.session.file_download",
            "cowrie.session.file_upload",
        ):
            d = self.upload(event["shasum"], event["outfile"])
            d.addErrback(
                lambda f: self._log.warn(
                    "output_s3: upload failed: {error}",
                    error=f.getErrorMessage(),
                )
            )

    @defer.inlineCallbacks
    def _object_exists_remote(self, shasum):
        try:
            yield threads.deferToThread(
                self.client.head_object,
                Bucket=self.bucket,
                Key=shasum,
            )
        except ClientError as e:
            if e.response["Error"]["Code"] == "404":
                defer.returnValue(False)
            raise

        defer.returnValue(True)

    def _put_file(self, shasum: str, filename: str) -> None:
        with open(filename, "rb") as fp:
            body = fp.read()
        self.client.put_object(
            Bucket=self.bucket,
            Key=shasum,
            Body=body,
            ContentType="application/octet-stream",
        )

    @defer.inlineCallbacks
    def upload(self, shasum, filename):
        if shasum in self.seen:
            self._log.info(
                "Already uploaded file with sha {shasum} to S3", shasum=shasum
            )
            return

        exists = yield self._object_exists_remote(shasum)
        if exists:
            self._log.info(
                "Somebody else already uploaded file with sha {shasum} to S3",
                shasum=shasum,
            )
            self.seen.add(shasum)
            return

        self._log.info(
            "Uploading file with sha {shasum} ({filename}) to S3",
            shasum=shasum,
            filename=filename,
        )
        yield threads.deferToThread(self._put_file, shasum, filename)

        self.seen.add(shasum)
