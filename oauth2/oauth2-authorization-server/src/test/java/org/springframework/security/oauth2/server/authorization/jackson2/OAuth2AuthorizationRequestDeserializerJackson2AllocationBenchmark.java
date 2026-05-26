/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.oauth2.server.authorization.jackson2;

import java.io.Serializable;
import java.lang.management.ManagementFactory;
import java.security.Principal;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.management.ThreadMXBean;
import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.jackson2.SecurityJackson2Modules;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.web.authentication.WebAuthenticationDetails;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Jackson 2 counterpart of
 * {@code o.s.s.oauth2.server.authorization.jackson.OAuth2AuthorizationRequestDeserializerAllocationBenchmark}.
 * Identical fixture and measurement methodology, but configured against
 * {@link SecurityJackson2Modules} and {@link ObjectMapper} to determine whether the
 * per-call introspection cost is unique to the Jackson 3 path or pre-existing in Jackson 2.
 */
@SuppressWarnings("removal")
public class OAuth2AuthorizationRequestDeserializerJackson2AllocationBenchmark {

	private static final int WARMUP_ITERS = 5_000;

	private static final int MEASURED_ITERS = 50_000;

	@Test
	public void measureAllocation() throws Exception {
		ObjectMapper mapper = new ObjectMapper();
		mapper.registerModules(SecurityJackson2Modules.getModules(getClass().getClassLoader()));
		mapper.registerModule(new OAuth2AuthorizationServerJackson2Module());
		mapper.addMixIn(SamplePrincipal.class, SamplePrincipalMixin.class);

		Map<String, Object> attributes = buildAttributes();
		String json = mapper.writeValueAsString(attributes);

		Map<String, Object> roundTripped = mapper.readValue(json, Map.class);
		assertThat(roundTripped).containsKey(Principal.class.getName());
		assertThat(roundTripped).containsKey(OAuth2AuthorizationRequest.class.getName());
		assertThat(roundTripped.get(Principal.class.getName()))
			.isInstanceOf(UsernamePasswordAuthenticationToken.class);

		ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
		long tid = Thread.currentThread().getId();

		for (int i = 0; i < WARMUP_ITERS; i++) {
			mapper.readValue(json, Map.class);
		}

		long bytesStart = tmx.getThreadAllocatedBytes(tid);
		long nanosStart = System.nanoTime();
		for (int i = 0; i < MEASURED_ITERS; i++) {
			mapper.readValue(json, Map.class);
		}
		long elapsedNs = System.nanoTime() - nanosStart;
		long bytesAllocated = tmx.getThreadAllocatedBytes(tid) - bytesStart;

		System.out.printf(
				"jackson2 alloc benchmark: iters=%d elapsed_ms=%d alloc_total_bytes=%d "
						+ "alloc_per_call_bytes=%d ns_per_call=%d json_size_bytes=%d%n",
				MEASURED_ITERS, elapsedNs / 1_000_000, bytesAllocated, bytesAllocated / MEASURED_ITERS,
				elapsedNs / MEASURED_ITERS, json.length());
	}

	private static Map<String, Object> buildAttributes() {
		String accountId = UUID.randomUUID().toString();
		String sessionId = UUID.randomUUID().toString();
		String state = UUID.randomUUID().toString();
		String remoteAddress = "127.0.0.1";
		String clientId = "sample-client";
		String authorizationUri = "https://id.example.com/oauth2/authorize";
		String redirectUri = "https://app.example.com/authorized";
		String authorizationRequestUri = authorizationUri + "?response_type=code&client_id=" + clientId + "&scope=read"
				+ "&state=" + state + "&redirect_uri=" + redirectUri;

		SamplePrincipal principalUserDetails = new SamplePrincipal(accountId, false, 1_700_000_000_000L);
		List<GrantedAuthority> authorities = List.of(FactorGrantedAuthority.fromAuthority("FACTOR_PASSWORD"));
		UsernamePasswordAuthenticationToken principal = UsernamePasswordAuthenticationToken
			.authenticated(principalUserDetails, null, authorities);
		principal.setDetails(new WebAuthenticationDetails(remoteAddress, sessionId));

		OAuth2AuthorizationRequest authorizationRequest = OAuth2AuthorizationRequest.authorizationCode()
			.authorizationUri(authorizationUri)
			.clientId(clientId)
			.redirectUri(redirectUri)
			.scopes(Set.of("read"))
			.state(state)
			.authorizationRequestUri(authorizationRequestUri)
			.additionalParameters(new HashMap<>())
			.attributes(new HashMap<>())
			.build();

		Map<String, Object> attributes = new LinkedHashMap<>();
		attributes.put(OAuth2AuthorizationRequest.class.getName(), authorizationRequest);
		attributes.put(Principal.class.getName(), principal);
		return Collections.unmodifiableMap(attributes);
	}

	public static class SamplePrincipal implements UserDetails, Serializable {

		private static final long serialVersionUID = 1L;

		private String accountId = "";

		private boolean loginByGracePeriod;

		private long registrationDate;

		public SamplePrincipal() {
		}

		public SamplePrincipal(String accountId, boolean loginByGracePeriod, long registrationDate) {
			this.accountId = accountId;
			this.loginByGracePeriod = loginByGracePeriod;
			this.registrationDate = registrationDate;
		}

		public String getAccountId() {
			return this.accountId;
		}

		public void setAccountId(String accountId) {
			this.accountId = accountId;
		}

		public boolean isLoginByGracePeriod() {
			return this.loginByGracePeriod;
		}

		public void setLoginByGracePeriod(boolean loginByGracePeriod) {
			this.loginByGracePeriod = loginByGracePeriod;
		}

		public long getRegistrationDate() {
			return this.registrationDate;
		}

		public void setRegistrationDate(long registrationDate) {
			this.registrationDate = registrationDate;
		}

		@Override
		public Collection<? extends GrantedAuthority> getAuthorities() {
			return Collections.emptyList();
		}

		@Override
		public String getPassword() {
			return "";
		}

		@Override
		public String getUsername() {
			return this.accountId;
		}

	}

	@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
	@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
			isGetterVisibility = JsonAutoDetect.Visibility.NONE)
	@JsonIgnoreProperties(ignoreUnknown = true)
	abstract static class SamplePrincipalMixin {

	}

}