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

import com.ibm.websphere.ssl.JSSEHelper;
import com.ibm.websphere.ssl.SSLConfigChangeEvent;
import com.ibm.websphere.ssl.SSLConfigChangeListener;

/**
 * Trivial endpoint on the target server. Returns "pong remotePort=N" with an explicit
 * Content-Length so that raw-socket clients can reuse the persistent connection. The remote
 * port identifies the client's TCP connection, so a test can tell whether two requests
 * travelled over the same connection.
 */
@WebServlet(urlPatterns = "/ping", loadOnStartup = 1)
public class PingServlet extends HttpServlet implements SSLConfigChangeListener {

    private static final long serialVersionUID = 1L;

    public static final String BODY_PREFIX = "pong";

    private static volatile boolean configChanged = false;
    private static volatile String changedAlias = null;
    private static volatile String changedState = null;

    @Override
    public void init() throws ServletException {
        super.init();
        try {
            // "defaultSSLConfig" is passed because that is the ID of the SSL configuration element on the target server
            JSSEHelper.getInstance().registerSSLConfigChangeListener("defaultSSLConfig", null, this);
        } catch (Exception e) {
            throw new ServletException("Failed to register SSLConfigChangeListener", e);
        }
    }

    @Override
    public void destroy() {
        // deregisterSSLConfigChangeListener() declares throws SSLException, but HttpServlet.destroy() does not allow checked exceptions to be thrown from its signature
        try {
            JSSEHelper.getInstance().deregisterSSLConfigChangeListener(this);
        } catch (Exception ignore) {}
        super.destroy();
    }

    @Override
    public void stateChanged(SSLConfigChangeEvent event) {
        configChanged = true;
        // In SSLConfigManager.notifySSLConfigChangeListener, Liberty explicitly performs a null check before invoking the callback
        // This null check is purely defensive programming for edge cases
        if (event != null) {
            changedAlias = event.getAlias();
            changedState = event.getState();
        }
    }

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        String op = request.getParameter("op");
        if ("listenerstatus".equals(op)) {
            String body = "OK:changed=" + configChanged + ",alias=" + changedAlias + ",state=" + changedState;
            response.setContentType("text/plain");
            response.setCharacterEncoding("UTF-8");
            response.setContentLength(body.length());
            response.getWriter().write(body);
            return;
        } else if ("resetlistener".equals(op)) {
            configChanged = false;
            changedAlias = null;
            changedState = null;
            String body = "OK:reset";
            response.setContentType("text/plain");
            response.setCharacterEncoding("UTF-8");
            response.setContentLength(body.length());
            response.getWriter().write(body);
            return;
        }
        // If no operation is specified, control falls through to the default behavior
        String body = BODY_PREFIX + " remotePort=" + request.getRemotePort();
        response.setContentType("text/plain");
        response.setCharacterEncoding("UTF-8");
        response.setContentLength(body.length());
        response.getWriter().write(body);
    }
}
