"""Keep the internal Keycloak admin API off the public host route."""
import os
import agent
import agent.tasks

def restrict_admin(host, lets_encrypt=False):
    agent.set_route({
        'instance': os.environ['MODULE_ID'] + '-admin',
        'url': 'http://127.0.0.1:' + os.environ['TCP_PORT'],
        'host': host, 'path': '/admin', 'ip_allowlist': ['127.0.0.1/32', '::1/128'],
        'http2https': True, 'lets_encrypt': lets_encrypt,
    })


def remove_admin_route():
    """Drop the restriction: the host route then also serves /admin."""
    instance = os.environ['MODULE_ID'] + '-admin'
    traefik = agent.resolve_agent_id('traefik@node')
    if traefik and agent.get_route(instance):
        response = agent.tasks.run(agent_id=traefik, action='delete-route',
                                   data={'instance': instance},
                                   extra={'isNotificationHidden': True})
        agent.assert_exp(response['exit_code'] == 0, 'Unable to remove admin route')
