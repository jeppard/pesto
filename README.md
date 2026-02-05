This is only a mirror of the original Repository. The source code was provided by Tore Frederiksen since the original copy is no longer online.
This Version is only a local copy provided by Tore Frederiksen and may not be finished.

Following Changes have been made:
- Adding this Pretext to the README
- Ported to Java 1.8
- Added Dependency to repository

The original content of the README follows:

PESTO
===========
This PESTO (ProactivEly Secure diStributed single sign-On) project allows you to run a distributed Single Sign-On REST server. These servers will collaboratively construct a distributed RSA-signed JWT, which can be combined on the client to a standard JWT. This JWT can be verified by, for example the Auth0 library. 

This code base contains code for the servers (along with self-signed certificate for a proof-of-concept instantiation) and for a client. 

For more details about the project and protocols please have a look at the paper "PESTO: Proactively Secure Distributed Single Sign-On, or How to Trust a Hacked Server" by Carsten Baum, Tore K. Frederiksen, Julia Hesse, Anja Lehmann, and Avishay Yanai published at IEEE Euro Security and Privacy, 2020 with a full version available [here](https://eprint.iacr.org/2019/1470).

Overview of the code base
===========
The code in this repository is a proof-of-concept implementation that has be used for benchmarking purposes in relation to the paper mentioned above. However, this code is part of the a larger project; the OLYMPUS project.
The code base for this larger project is available [here](https://bitbucket.alexandra.dk/projects/OL/repos/olympus-identity).

This implementation provides code to run distributed single sign-on servers (in package eu.olympus.server) and to run a client (in package eu.olympus.client), that can combine distributed tokens from the servers into a single RSA signed JWT token that can be verified by a service provider (an example of such a service provider is given in package eu.olympus.verifier).
The code base also includes a benchmarking "client" (in package eu.olympus.benchmark).

Usage
==========
The code has been written in Java 1.8 and uses Maven, so make sure you use that compiler and have Maven installed.
To run the tests go to the root of the project and run `mvn initialize` followed by `mvn clean install package`.

To run a server execute the following from the root of the project:
`java -jar target/PESTO-IdP-jar-with-dependencies.jar <http port> <server ID integer> <https port> <key store location> <key store username> <key store password>`

If you wish to run the benchmarks then first start two servers: 
`java -jar target/PESTO-IdP-jar-with-dependencies.jar 80 0 9998 keystore.jks server1 server1`
`java -jar target/PESTO-IdP-jar-with-dependencies.jar 8080 1 9999 keystore.jks server1 server1`
Then run eu.olympus.benchmark.Benhcmark.java from your IDE with the first and second argument being the the IP of  server 0 and server 1.


License
===========
The source code of the PESTO project is licensed under the Apache License, Version 2.0.


Acknowledgements
===============
This code and the before-mentioned paper has been done as part of [the OLYMPUS project](www.olympus-project.eu), which has received funding from the European Unions Horizon 2020 research and innovation programme under grant agreement No 786725.
