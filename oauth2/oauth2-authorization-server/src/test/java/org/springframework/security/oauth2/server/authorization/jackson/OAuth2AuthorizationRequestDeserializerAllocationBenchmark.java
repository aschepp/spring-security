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

package org.springframework.security.oauth2.server.authorization.jackson;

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
import com.sun.management.ThreadMXBean;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.web.authentication.WebAuthenticationDetails;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Allocation benchmark for the {@code attributes}-column round-trip used by
 * {@code JdbcOAuth2AuthorizationService}. Models an OAuth2 authorization row in the
 * shape that Spring Authorization Server persists: authorization-code grant, single
 * scope, an authenticated principal carrying a custom {@code UserDetails}, a
 * {@link FactorGrantedAuthority}, and a {@link WebAuthenticationDetails}.
 *
 * <p>All identifiers are synthetic ({@link UUID#randomUUID()}); no production data
 * is referenced.
 *
 * <p>Measures bytes allocated by the current thread across N deserialize iterations.
 * Reports {@code alloc_per_call_bytes} and {@code ns_per_call} so before/after
 * measurements are a single line of stdout difference. Not a perf regression test
 * (no assertion) — a measurement harness only.
 */
public class OAuth2AuthorizationRequestDeserializerAllocationBenchmark {

	private static final int WARMUP_ITERS = 5_000;

	private static final int MEASURED_ITERS = 50_000;

	@Test
	public void measureAllocation() {
		BasicPolymorphicTypeValidator.Builder validatorBuilder = BasicPolymorphicTypeValidator.builder()
			.allowIfSubType(SamplePrincipal.class);
		JsonMapper mapper = JsonMapper.builder()
			.addModules(SecurityJacksonModules.getModules(getClass().getClassLoader(), validatorBuilder))
			.addMixIn(SamplePrincipal.class, SamplePrincipalMixin.class)
			.build();

		Map<String, Object> attributes = buildAttributes();
		String json = mapper.writeValueAsString(attributes);

		// Sanity: round-trip preserves the principal shape.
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
				"alloc benchmark: iters=%d elapsed_ms=%d alloc_total_bytes=%d "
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

	/**
	 * Stand-in for a custom application {@code UserDetails} implementation, used only
	 * to make the persisted principal polymorphic in the {@code attributes} JSON.
	 */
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

	/**
	 * Jackson mix-in enabling polymorphic deserialization of {@link SamplePrincipal} when
	 * it appears inside a {@code Map<String, Object>} — the shape Spring Authorization
	 * Server persists into {@code oauth2_authorization.attributes}.
	 */
	@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
	@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
			isGetterVisibility = JsonAutoDetect.Visibility.NONE)
	@JsonIgnoreProperties(ignoreUnknown = true)
	abstract static class SamplePrincipalMixin {

	}

}