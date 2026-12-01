/*******************************************************************************
 * Copyright (c) 2026 IBM Corporation and others.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License 2.0
 * which accompanies this distribution, and is available at
 * http://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *     IBM Corporation - initial API and implementation
 *******************************************************************************/
package io.openliberty.ssl.fat.truststorereload.target;

import java.io.IOException;

import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Trivial endpoint on the target server. Returns "pong remotePort=N" with an explicit
 * Content-Length so that raw-socket clients can reuse the persistent connection. The remote
 * port identifies the client's TCP connection, so a test can tell whether two requests
 * travelled over the same connection.
 */
@WebServlet(urlPatterns = "/ping")
public class PingServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    public static final String BODY_PREFIX = "pong";

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String body = BODY_PREFIX + " remotePort=" + request.getRemotePort();
        response.setContentType("text/plain");
        response.setCharacterEncoding("UTF-8");
        response.setContentLength(body.length());
        response.getWriter().write(body);
    }
}
