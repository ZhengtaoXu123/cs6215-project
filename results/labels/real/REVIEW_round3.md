# Round-3 labels to verify (2026-11-29)

Alarms of B0b/B0c and N2 on the real projects that no LLM method kept, so they were never labelled.
145 alarms, grouped by the 27 rules in `scripts/prelabel_real.py` (block `round 3`).
Check each rule: is the label right for every alarm it covers? Mark ✓ or write the correct label.
74 further new alarms match rules you already verified on 2026-11-28 and are not listed.

## R1. jolokia: FP — source_not_attacker_controlled (multicast discovery packet address)
Rule: source contains `DiscoveryIncomingMessage`, sink contains `*` · certainty high · 2 alarms

| source | sink |
|---|---|
| DiscoveryIncomingMessage.<init>:28<br>`sourceAddress = pPacket.getAddress();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| MulticastSocketListenerThread.receiveMessage:119<br>`logHandler.info("Error while handling discovery request" + (packet.getAddress() != null ? ` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R2. jolokia: FP — source_not_attacker_controlled (multicast discovery packet address, log only)
Rule: source contains `MulticastSocketListenerThread`, sink contains `*` · certainty high · 1 alarms

| source | sink |
|---|---|
| MulticastSocketListenerThread.send:157<br>`logHandler.info(address + "<-- Can not send discovery response to " + packet.getAddress())` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R3. jolokia: FP — different_value (Origin/Referer/CORS headers or remote address, not the callback)
Rule: source contains `AgentServlet: `, sink contains `IoUtil: void streamResponseAndClose` · certainty medium · 7 alarms

| source | sink |
|---|---|
| AgentServlet.doOptions:257<br>`req.getHeader("Origin"),` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| AgentServlet.doOptions:258<br>`req.getHeader("Access-Control-Request-Headers"));` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| AgentServlet.handle:269<br>`requestHandler.checkAccess(allowDnsReverseLookup ? pReq.getRemoteHost() : null,` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| AgentServlet.handle:270<br>`pReq.getRemoteAddr(),` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| AgentServlet.getOriginOrReferer:306<br>`String origin = pReq.getHeader("Origin");` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| AgentServlet.getOriginOrReferer:308<br>`origin = pReq.getHeader("Referer");` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| AgentServlet.setCorsHeader:376<br>`String origin = requestHandler.extractCorsOrigin(pReq.getHeader("Origin"));` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R4. jolokia: FP — different_value (agent URL, not the callback)
Rule: source contains `AgentServlet: void updateAgentDetailsIfNeeded`, sink contains `*` · certainty medium · 1 alarms

| source | sink |
|---|---|
| AgentServlet.updateAgentDetailsIfNeeded:322<br>`String url = getBaseUrl(NetworkUtil.sanitizeLocalUrl(pReq.getRequestURL().toString()),` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R5. jolokia: FP — different_value (agent URL, not the callback)
Rule: source contains `AgentServlet: java.lang.String getBaseUrl`, sink contains `*` · certainty medium · 1 alarms

| source | sink |
|---|---|
| AgentServlet.getBaseUrl:344<br>`String host = getIpIfPossible(url.getHost());` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R6. jolokia: FP — different_value (POST URI/encoding, not the callback)
Rule: source contains `AgentServlet$3`, sink contains `*` · certainty medium · 2 alarms

| source | sink |
|---|---|
| AgentServlet$3.handleRequest:418<br>`String encoding = pReq.getCharacterEncoding();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| AgentServlet$3.handleRequest:420<br>`return requestHandler.handlePostRequest(pReq.getRequestURI(),is, encoding, getParameterMap` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R7. jolokia: FP — different_value (GET URI, not the callback)
Rule: source contains `AgentServlet$4`, sink contains `*` · certainty medium · 1 alarms

| source | sink |
|---|---|
| AgentServlet$4.handleRequest:430<br>`return requestHandler.handleGetRequest(pReq.getRequestURI(),pReq.getPathInfo(), getParamet` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R8. jolokia: FP — source_not_attacker_controlled (servlet init parameter)
Rule: source contains `ServletConfigFacade`, sink contains `*` · certainty high · 1 alarms

| source | sink |
|---|---|
| AgentServlet$ServletConfigFacade.getParameter:568<br>`return config.getInitParameter(pName);` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R9. jolokia: FP — source_not_attacker_controlled (servlet context init parameter)
Rule: source contains `ServletContextFacade`, sink contains `*` · certainty high · 1 alarms

| source | sink |
|---|---|
| AgentServlet$ServletContextFacade.getParameter:587<br>`return servletContext.getInitParameter(pName);` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R10. jolokia: FP — not_a_sink (URI.toString)
Rule: source contains `*`, sink contains `ParsedUri: java.lang.String toString` · certainty high · 1 alarms

| source | sink |
|---|---|
| JolokiaHttpHandler.doHandle:217<br>`URI uri = pExchange.getRequestURI();` | ParsedUri.toString:156<br>`return uri.toString();` |

Verdict: ☐ correct ☐ change to: ____

## R11. jolokia: FP — not_a_sink (request dispatch)
Rule: source contains `*`, sink contains `JolokiaHttpHandler: org.json.simple.JSONAware executeGetRequest` · certainty high · 1 alarms

| source | sink |
|---|---|
| JolokiaHttpHandler.doHandle:217<br>`URI uri = pExchange.getRequestURI();` | JolokiaHttpHandler.executeGetRequest:265<br>`return requestHandler.handleGetRequest(parsedUri.getUri().toString(),parsedUri.getPathInfo` |

Verdict: ☐ correct ☐ change to: ____

## R12. jolokia: FP — different_value (Origin/Referer/Content-Type headers or method, not the callback)
Rule: source contains `JolokiaHttpHandler: `, sink contains `IoUtil: void streamResponseAndClose` · certainty medium · 4 alarms

| source | sink |
|---|---|
| JolokiaHttpHandler.doHandle:225<br>`String method = pExchange.getRequestMethod();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| JolokiaHttpHandler.extractOriginOrReferer:252<br>`String origin = headers.getFirst("Origin");` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| JolokiaHttpHandler.extractOriginOrReferer:254<br>`origin = headers.getFirst("Referer");` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| JolokiaHttpHandler.executePostRequest:271<br>`String cType =  headers.getFirst("Content-Type");` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R13. jolokia: FP — different_value (agent URL, not the callback)
Rule: source contains `NetworkUtil: java.lang.String sanitizeLocalUrl`, sink contains `*` · certainty medium · 2 alarms

| source | sink |
|---|---|
| NetworkUtil.sanitizeLocalUrl:190<br>`String host = url.getHost();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| NetworkUtil.sanitizeLocalUrl:193<br>`return new URL(url.getProtocol(), address.getHostAddress(), port, url.getFile()).toExterna` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R14. jolokia: FP — source_not_attacker_controlled (service definition file on the classpath)
Rule: source contains `ServiceObjectFactory`, sink contains `*` · certainty high · 2 alarms

| source | sink |
|---|---|
| ServiceObjectFactory.readServiceDefinitionFromUrl:91<br>`line = reader.readLine();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| ServiceObjectFactory.readServiceDefinitionFromUrl:94<br>`line = reader.readLine();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R15. jolokia: FP — source_not_attacker_controlled (restrictor policy XML from the operator)
Rule: source contains `Checker: `, sink contains `*` · certainty high · 5 alarms

| source | sink |
|---|---|
| AbstractChecker.assertNodeName:52<br>`"Expected element " + buffer.toString() + " but got " + pNode.getNodeName());` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| CorsChecker.<init>:65<br>`String p = node.getTextContent().trim().toLowerCase();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| HttpMethodChecker.<init>:63<br>`String methodName = commandNode.getTextContent().trim().toLowerCase();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| NetworkChecker.<init>:78<br>`String host = hostNode.getTextContent().trim().toLowerCase();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |
| RequestTypeChecker.<init>:66<br>`String typeName = commandNode.getTextContent().trim();` | IoUtil.streamResponseAndClose:36<br>`pWriter.write(callback);` |

Verdict: ☐ correct ☐ change to: ____

## R16. spark: FP — source_not_a_path (method-override header, used for routing)
Rule: source contains `MatcherFilter: java.lang.String getHttpMethodFrom`, sink contains `*` · certainty high · 10 alarms

| source | sink |
|---|---|
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ExternalResource.<init>:40<br>`file = new File(StringUtils.cleanPath(path));` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |
| MatcherFilter.getHttpMethodFrom:166<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | JarResourceHandler.loadStream:109<br>`return JarResourceHandler.class.getResourceAsStream(path);` |

Verdict: ☐ correct ☐ change to: ____

## R17. spark: FP — different_value (jar handler never builds a ClassPathResource)
Rule: source contains `JarResourceHandler: `, sink contains `ResourceUtils: java.io.File getFile` · certainty high · 8 alarms

| source | sink |
|---|---|
| JarResourceHandler.getResource:68<br>`pathInfo = request.getPathInfo();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| JarResourceHandler.getResource:68<br>`pathInfo = request.getPathInfo();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| JarResourceHandler.getResource:72<br>`pathInfo = request.getPathInfo();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| JarResourceHandler.getResource:72<br>`pathInfo = request.getPathInfo();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| JarResourceHandler.getResource:67<br>`servletPath = request.getServletPath();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| JarResourceHandler.getResource:67<br>`servletPath = request.getServletPath();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| JarResourceHandler.getResource:71<br>`servletPath = request.getServletPath();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| JarResourceHandler.getResource:71<br>`servletPath = request.getServletPath();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |

Verdict: ☐ correct ☐ change to: ____

## R18. spark: TP — feasible_flow (SparkFilter deployment; getFile(URL) via ClassPathResource.getFile())
Rule: source contains `FilterTools: `, sink contains `ResourceUtils: java.io.File getFile` · certainty high · 2 alarms

| source | sink |
|---|---|
| FilterTools.getRelativePath:34<br>`String path = request.getRequestURI();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| FilterTools.getRelativePath:34<br>`String path = request.getRequestURI();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |

Verdict: ☐ correct ☐ change to: ____

## R19. spark: FP — source_not_a_path (Accept-Encoding header only selects gzip)
Rule: source contains `GzipUtils: `, sink contains `*` · certainty high · 3 alarms

| source | sink |
|---|---|
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ExternalResource.<init>:40<br>`file = new File(StringUtils.cleanPath(path));` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |

Verdict: ☐ correct ☐ change to: ____

## R20. spark: FP — source_not_a_request (URL accessor inside getFile/toURI, not an HTTP request read)
Rule: source contains `ResourceUtils: `, sink contains `*` · certainty medium · 30 alarms

| source | sink |
|---|---|
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ExternalResource.<init>:40<br>`file = new File(StringUtils.cleanPath(path));` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | JarResourceHandler.loadStream:109<br>`return JarResourceHandler.class.getResourceAsStream(path);` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ExternalResource.<init>:40<br>`file = new File(StringUtils.cleanPath(path));` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | JarResourceHandler.loadStream:109<br>`return JarResourceHandler.class.getResourceAsStream(path);` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ExternalResource.<init>:40<br>`file = new File(StringUtils.cleanPath(path));` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | JarResourceHandler.loadStream:109<br>`return JarResourceHandler.class.getResourceAsStream(path);` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| ResourceUtils.toURI:327<br>`return toURI(url.toString());` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |

Verdict: ☐ correct ☐ change to: ____

## R21. spark27: FP — not_a_sink (protectAgainstForExternal is the traversal check itself)
Rule: source contains `*`, sink contains `DirectoryTraversal: ` · certainty high · 10 alarms

| source | sink |
|---|---|
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| AbstractResourceHandler.getResource:51<br>`pathInfo = request.getPathInfo();` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| AbstractResourceHandler.getResource:55<br>`pathInfo = request.getPathInfo();` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| FilterTools.getRelativePath:34<br>`String path = request.getRequestURI();` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| AbstractResourceHandler.getResource:50<br>`servletPath = request.getServletPath();` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |
| AbstractResourceHandler.getResource:54<br>`servletPath = request.getServletPath();` | DirectoryTraversal.protectAgainstForExternal:19<br>`String nixLikePath = Paths.get(path).toAbsolutePath().toString().replace("\\", "/");` |

Verdict: ☐ correct ☐ change to: ____

## R22. spark27: FP — source_not_a_path (URI, Accept header and method override used for routing)
Rule: source contains `MatcherFilter: `, sink contains `*` · certainty high · 24 alarms

| source | sink |
|---|---|
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| MatcherFilter.doFilter:103<br>`String uri = httpRequest.getRequestURI();` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| MatcherFilter.doFilter:104<br>`String acceptType = httpRequest.getHeader(ACCEPT_TYPE_REQUEST_MIME_HEADER);` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| MatcherFilter.getHttpMethodFrom:196<br>`String method = httpRequest.getHeader(HTTP_METHOD_OVERRIDE_HEADER);` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |

Verdict: ☐ correct ☐ change to: ____

## R23. spark27: TP — feasible_flow (classpath branch: resource.isReadable() -> getFile(URL))
Rule: source contains `AbstractResourceHandler: `, sink contains `ResourceUtils: java.io.File getFile` · certainty high · 8 alarms

| source | sink |
|---|---|
| AbstractResourceHandler.getResource:51<br>`pathInfo = request.getPathInfo();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| AbstractResourceHandler.getResource:51<br>`pathInfo = request.getPathInfo();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| AbstractResourceHandler.getResource:55<br>`pathInfo = request.getPathInfo();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| AbstractResourceHandler.getResource:55<br>`pathInfo = request.getPathInfo();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| AbstractResourceHandler.getResource:50<br>`servletPath = request.getServletPath();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| AbstractResourceHandler.getResource:50<br>`servletPath = request.getServletPath();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| AbstractResourceHandler.getResource:54<br>`servletPath = request.getServletPath();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| AbstractResourceHandler.getResource:54<br>`servletPath = request.getServletPath();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |

Verdict: ☐ correct ☐ change to: ____

## R24. spark27: TP — feasible_flow (SparkFilter deployment, classpath branch)
Rule: source contains `FilterTools: `, sink contains `ResourceUtils: java.io.File getFile` · certainty high · 2 alarms

| source | sink |
|---|---|
| FilterTools.getRelativePath:34<br>`String path = request.getRequestURI();` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| FilterTools.getRelativePath:34<br>`String path = request.getRequestURI();` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |

Verdict: ☐ correct ☐ change to: ____

## R25. spark27: FP — different_value (getPathInfo() only in the traversal-detection log message)
Rule: source contains `StaticFilesConfiguration: boolean consume`, sink contains `*` · certainty high · 8 alarms

| source | sink |
|---|---|
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| StaticFilesConfiguration.consume:79<br>`+ httpRequest.getPathInfo());` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |

Verdict: ☐ correct ☐ change to: ____

## R26. spark27: FP — source_not_a_path (Accept-Encoding header only selects gzip)
Rule: source contains `GzipUtils: `, sink contains `*` · certainty high · 8 alarms

| source | sink |
|---|---|
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ResourceUtils.getFile:219<br>`return new File(toURI(resourceUrl).getSchemeSpecificPart());` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ResourceUtils.getFile:222<br>`return new File(resourceUrl.getFile());` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ClassPathResource.exists:120<br>`url = this.clazz.getResource(this.path);` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ClassPathResource.exists:122<br>`url = this.classLoader.getResource(this.path);` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ClassPathResource.getInputStream:139<br>`is = this.clazz.getResourceAsStream(this.path);` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ClassPathResource.getInputStream:141<br>`is = this.classLoader.getResourceAsStream(this.path);` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ClassPathResource.getURL:161<br>`url = this.clazz.getResource(this.path);` |
| GzipUtils.checkAndWrap:66<br>`boolean acceptsGzip = Collections.list(httpRequest.getHeaders(ACCEPT_ENCODING)).stream().a` | ClassPathResource.getURL:163<br>`url = this.classLoader.getResource(this.path);` |

Verdict: ☐ correct ☐ change to: ____

