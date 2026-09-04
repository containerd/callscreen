/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

// Package callscreen enforces constraints on destination IP address and scheme.
//
// # Address class
//
// Destinations are classified by their IP address. A policy can be set
// permitting a client to reach destinations of a particular class. The baseline
// policy permits public addresses, plus the target's address classes.
//
//	                      destination
//	baseline        pub  priv  loop  link  cgnat  meta  test  resv
//	public           Y    .     .     .      .     .     .     .
//	private          Y    Y     .     .      .     .     .     .
//	loopback         Y    .     Y     .      .     .     .     .
//	link-local       Y    .     .     Y      .     .     .     .
//	carrier NAT      Y    .     .     .      Y     .     .     .
//	metadata         Y    .     .     .      .     Y     .     .
//	testing          Y    .     .     .      .     .     Y     .
//	reserved         Y    .     .     .      .     .     .     Y
//
// [Classify] reports an address's [Class].
//
// # Scheme
//
// Requests are classified by scheme. HTTP is only permitted if the initial
// baseline was HTTP, otherwise subsequent requests must all be HTTPS. No other
// scheme is permitted.
//
// # Choosing a baseline
//
// [New] requires [WithTarget], which sets the scheme baseline from the target
// URL. An address-literal target adds its class: http://127.0.0.1:5000 permits
// loopback and public addresses over http or https.
package callscreen
