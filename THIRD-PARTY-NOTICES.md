# Third-party software in DaemoxCP Mail

DaemoxCP Mail is free software under the GNU Affero General Public License, version 3 only ([LICENSE](LICENSE)),
Created by Pietro Giuseppe D'Amico. Its jar and its pages carry the software below, each under its own licence. Every
licence text, and every NOTICE file an Apache-licensed library ships, is in [licenses/](licenses) and, inside the jar,
in `META-INF/licenses/`. ThirdPartyNoticesTest checks that this list matches what the jar really holds.

The programs the panel installs on the server (Postfix, Dovecot, Rspamd, ClamAV, Redis, MySQL, Roundcube, nginx,
fail2ban and the others) are not part of DaemoxCP Mail: they come from the FreeBSD package collection, each under its
own licence. Their names are trademarks of their owners: see [TRADEMARKS.md](TRADEMARKS.md).

## In the pages (the browser receives these files)

| Component | Version | Licence | Licence text |
|---|---|---|---|
| Bootstrap (`vendor/bootstrap.min.css`, `vendor/bootstrap.bundle.min.js`) | 5.3.0 | MIT | [licenses/web/bootstrap-5.3.0-LICENSE](licenses/web/bootstrap-5.3.0-LICENSE) |
| Popper, inside Bootstrap's bundle | 2.11 | MIT | [licenses/web/popper-core-2.11-LICENSE.md](licenses/web/popper-core-2.11-LICENSE.md) |
| Chart.js (`vendor/chart.umd.js`) | 4.5.1 | MIT | [licenses/web/chart.js-4.5.1-LICENSE.md](licenses/web/chart.js-4.5.1-LICENSE.md) |
| @kurkle/color, inside Chart.js | 0.3.2 | MIT | [licenses/web/kurkle-color-0.3.2-LICENSE.md](licenses/web/kurkle-color-0.3.2-LICENSE.md) |
| Font Awesome Free (`fa/`): fonts, CSS | 7.3.1 | Fonts: SIL OFL 1.1 (Reserved Font Name "Font Awesome"); CSS: MIT; icons: CC BY 4.0 | [src/main/resources/fa/LICENSE.txt](src/main/resources/fa/LICENSE.txt) |

The files are the published ones: the fonts byte for byte, Bootstrap's and Chart.js's files as their packages ship
them, with their headers. Font Awesome's style sheet has one rule taken out (the brand icon of an AI product, U+E861,
which the panel never shows) and keeps its header with the attribution.

## In the jar (Java libraries)

| Component | Version | Licence | Licence text |
|---|---|---|---|
| COSE-JAVA `com.augustcellars.cose:cose-java` | 1.1.0 | BSD-3-Clause | [licenses/java/cose-java-1.1.0/LICENSE](licenses/java/cose-java-1.1.0/LICENSE) |
| Jackson annotations `com.fasterxml.jackson.core:jackson-annotations` | 2.23 | Apache-2.0 | [licenses/java/jackson-annotations-2.23/](licenses/java/jackson-annotations-2.23) (LICENSE, NOTICE) |
| Jackson core, with FastDoubleParser and Schubfach `com.fasterxml.jackson.core:jackson-core` | 2.23.1 | Apache-2.0; MIT | [licenses/java/jackson-core-2.23.1/](licenses/java/jackson-core-2.23.1) (LICENSE, NOTICE, FastDoubleParser-LICENSE, FastDoubleParser-ThirdParty-LICENSE, Schubfach-LICENSE) |
| Jackson databind `com.fasterxml.jackson.core:jackson-databind` | 2.23.1 | Apache-2.0 | [licenses/java/jackson-databind-2.23.1/](licenses/java/jackson-databind-2.23.1) (LICENSE, NOTICE) |
| Jackson dataformat CBOR `com.fasterxml.jackson.dataformat:jackson-dataformat-cbor` | 2.23.1 | Apache-2.0 | [licenses/java/jackson-dataformat-cbor-2.23.1/](licenses/java/jackson-dataformat-cbor-2.23.1) (LICENSE, NOTICE) |
| Jackson datatype JDK8 `com.fasterxml.jackson.datatype:jackson-datatype-jdk8` | 2.23.1 | Apache-2.0 | [licenses/java/jackson-datatype-jdk8-2.23.1/](licenses/java/jackson-datatype-jdk8-2.23.1) (LICENSE, NOTICE) |
| Jackson datatype JSR310 `com.fasterxml.jackson.datatype:jackson-datatype-jsr310` | 2.23.1 | Apache-2.0 | [licenses/java/jackson-datatype-jsr310-2.23.1/](licenses/java/jackson-datatype-jsr310-2.23.1) (LICENSE, NOTICE) |
| datautilities `com.github.peteroupc:datautilities` | 1.1.0 | CC0-1.0 | public domain dedication: <https://creativecommons.org/publicdomain/zero/1.0/> |
| numbers `com.github.peteroupc:numbers` | 1.8.2 | CC0-1.0 | public domain dedication: <https://creativecommons.org/publicdomain/zero/1.0/> |
| CBOR `com.upokecenter:cbor` | 4.5.6 | Unlicense | public domain dedication: <https://unlicense.org/> |
| JSR 305 annotations `com.google.code.findbugs:jsr305` | 3.0.2 | Apache-2.0 | [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt) |
| Error Prone annotations `com.google.errorprone:error_prone_annotations` | 2.21.1 | Apache-2.0 | [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt) |
| Guava failureaccess `com.google.guava:failureaccess` | 1.0.1 | Apache-2.0 | [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt) |
| Guava `com.google.guava:guava` | 32.1.3-jre | Apache-2.0 | [licenses/java/guava-32.1.3-jre/LICENSE](licenses/java/guava-32.1.3-jre/LICENSE) |
| Guava listenablefuture, empty `com.google.guava:listenablefuture` | 9999.0-empty-to-avoid-conflict-with-guava | Apache-2.0 | [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt) |
| J2ObjC annotations `com.google.j2objc:j2objc-annotations` | 2.8 | Apache-2.0 | [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt) |
| Protocol Buffers for Java `com.google.protobuf:protobuf-java` | 4.26.1 | BSD-3-Clause | [licenses/java/protobuf-java-4.26.1/LICENSE](licenses/java/protobuf-java-4.26.1/LICENSE) |
| Lanterna `com.googlecode.lanterna:lanterna` | 3.1.2 | LGPL-3.0-only | [licenses/java/lanterna-3.1.2/](licenses/java/lanterna-3.1.2) (LGPL-3.0.txt, GPL-3.0.txt) |
| MySQL Connector/J `com.mysql:mysql-connector-j` | 9.1.0 | GPL-2.0 with the Universal FOSS Exception 1.0 | [licenses/java/mysql-connector-j-9.1.0/LICENSE](licenses/java/mysql-connector-j-9.1.0/LICENSE) |
| WebAuthn server core `com.yubico:webauthn-server-core` | 2.5.0 | BSD-2-Clause; BSD-3-Clause (a part © Google) | [licenses/java/webauthn-server-core-2.5.0/COPYING](licenses/java/webauthn-server-core-2.5.0/COPYING) |
| Yubico util `com.yubico:yubico-util` | 2.5.0 | BSD-2-Clause; BSD-3-Clause (a part © Google) | [licenses/java/yubico-util-2.5.0/COPYING](licenses/java/yubico-util-2.5.0/COPYING) |
| EdDSA-Java `net.i2p.crypto:eddsa` | 0.3.0 | CC0-1.0 | public domain dedication: <https://creativecommons.org/publicdomain/zero/1.0/> |
| HttpClient 5 `org.apache.httpcomponents.client5:httpclient5` | 5.6.6 | Apache-2.0 | [licenses/java/httpclient5-5.6.6/](licenses/java/httpclient5-5.6.6) (LICENSE, NOTICE) |
| HttpCore 5 `org.apache.httpcomponents.core5:httpcore5` | 5.4.4 | Apache-2.0 | [licenses/java/httpcore5-5.4.4/](licenses/java/httpcore5-5.4.4) (LICENSE, NOTICE) |
| HttpCore 5 HTTP/2 `org.apache.httpcomponents.core5:httpcore5-h2` | 5.4.4 | Apache-2.0 | [licenses/java/httpcore5-h2-5.4.4/](licenses/java/httpcore5-h2-5.4.4) (LICENSE, NOTICE) |
| Checker Framework qualifiers `org.checkerframework:checker-qual` | 3.37.0 | MIT | [licenses/java/checker-qual-3.37.0/LICENSE.txt](licenses/java/checker-qual-3.37.0/LICENSE.txt) |
| JSON in Java `org.json:json` | 20241224 | Public domain | its LICENSE file reads "Public Domain." (<https://github.com/stleary/JSON-java/blob/20241224/LICENSE>) |
| jBCrypt `org.mindrot:jbcrypt` | 0.4 | ISC | [licenses/java/jbcrypt-0.4/LICENSE](licenses/java/jbcrypt-0.4/LICENSE) |
| SLF4J API `org.slf4j:slf4j-api` | 2.0.16 | MIT | [licenses/java/slf4j-api-2.0.16/LICENSE.txt](licenses/java/slf4j-api-2.0.16/LICENSE.txt) |
| SLF4J no-operation binding `org.slf4j:slf4j-nop` | 2.0.16 | MIT | [licenses/java/slf4j-nop-2.0.16/LICENSE.txt](licenses/java/slf4j-nop-2.0.16/LICENSE.txt) |
| SQLite JDBC, with SQLite (public domain) `org.xerial:sqlite-jdbc` | 3.47.1.0 | Apache-2.0 | [licenses/java/sqlite-jdbc-3.47.1.0/](licenses/java/sqlite-jdbc-3.47.1.0) (LICENSE, LICENSE.zentus) |

The Apache-licensed libraries' NOTICE files are kept word for word, as the Apache License 2.0 (section 4) asks.
Lanterna (LGPL-3.0) is inside a jar whose whole source is published under the AGPL-3.0, so anyone can rebuild it with
a changed Lanterna. MySQL Connector/J's Universal FOSS Exception allows it inside software under the AGPL-3.0.

Created by Pietro Giuseppe D'Amico.
