/*
    Calimero 3 - A library for KNX network access
    Copyright (c) 2010, 2026 B. Malinowsky

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA

    Linking this library statically or dynamically with other modules is
    making a combined work based on this library. Thus, the terms and
    conditions of the GNU General Public License cover the whole
    combination.

    As a special exception, the copyright holders of this library give you
    permission to link this library with independent modules to produce an
    executable, regardless of the license terms of these independent
    modules, and to copy and distribute the resulting executable under terms
    of your choice, provided that you also meet, for each linked independent
    module, the terms and conditions of the license of that module. An
    independent module is a module which is not derived from or based on
    this library. If you modify this library, you may extend this exception
    to your version of the library, but you are not obligated to do so. If
    you do not wish to do so, delete this exception statement from your
    version.
*/

package io.calimero.server.knxnetip;

import java.util.Optional;

import io.calimero.CloseEvent;
import io.calimero.knxnetip.EndpointAddress;

/**
 * Event informing about a planned or requested shutdown of a {@link KNXnetIPServer} instance.
 * <p>
 * An example for a shutdown request would be a reset request received with a cEMI device management message from
 * a KNXnet/IP client.
 *
 * @author B. Malinowsky
 */
public class ShutdownEvent extends CloseEvent
{
	private final EndpointAddress ctrlEndpt;

	/**
	 * Creates a new shutdown event.
	 *
	 * @param source the KNXnet/IP server instance
	 * @param initiator initiator of the close event, one of {@link #USER_REQUEST}, {@link #CLIENT_REQUEST} or
	 *        {@link #INTERNAL}
	 * @param reason brief textual description
	 */
	public ShutdownEvent(final KNXnetIPServer source, final int initiator, final String reason)
	{
		super(source, initiator, reason);
		ctrlEndpt = null;
	}

	/**
	 * Creates a new client-requested shutdown event initiated by a received reset message, using server endpoint
	 * information.
	 *
	 * @param source the KNXnet/IP server instance
	 * @param endpointName name of the server-side endpoint of the connection the client request was received
	 * @param ctrlEndpoint address of the client control endpoint
	 */
	public ShutdownEvent(final KNXnetIPServer source, final String endpointName, final EndpointAddress ctrlEndpoint)
	{
		super(source, CLIENT_REQUEST, "server reset request by " + endpointName);
		ctrlEndpt = ctrlEndpoint;
	}

	/**
	 * {@return the address of the initiating client's control endpoint, or an empty {@link Optional} if the shutdown
	 * request was initiated by other means}
	 */
	public final Optional<EndpointAddress> controlEndpoint() { return Optional.ofNullable(ctrlEndpt); }
}
