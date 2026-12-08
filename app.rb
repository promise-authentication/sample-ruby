require 'sinatra'
require 'sinatra/cookies'
require "sinatra/reloader" if development?

require 'json/jwt'
require 'net/https'
require 'httparty'

class NonceNotMatching < StandardError ; end
class IssuerNotTrusted < StandardError ; end

# The Promise instance this app signs in with. Staging sets
# PROMISE_ORIGIN=https://beta.promiseauthentication.org.
PROMISE_ORIGIN = ENV.fetch('PROMISE_ORIGIN', 'https://promiseauthentication.org')

get '/' do
  render_go_on
end

def render_go_on(error = nil)
  cookies[:nonce] = SecureRandom.uuid

  erb :go_on, locals: {
    error: error,
    href: "#{PROMISE_ORIGIN}/a/#{request.host}?nonce=#{ cookies[:nonce] }"
  }
end

get '/authenticate' do
  error = nil

  begin
    string = params[:id_token]
    payload = JSON::JWT.decode(string , :skip_verification)
    # Only trust keys from the Promise instance we sent the user to. Taking
    # the key URL from the unverified token would let anyone sign their own.
    raise IssuerNotTrusted, "Token issued by #{payload['iss']}, expected #{PROMISE_ORIGIN}" if payload['iss'] != PROMISE_ORIGIN
    jwks_url = "#{PROMISE_ORIGIN}/.well-known/jwks.json"
    jwks = JSON.parse(HTTParty.get(jwks_url).body)

    # The JWKS holds the current and the previous key; the token only needs
    # to verify against one of them.
    decoded_token = jwks["keys"].lazy.map do |jwk|
      JSON::JWT.decode string, JSON::JWK.new(jwk).to_key
    rescue JSON::JWT::Exception
      nil
    end.find(&:itself)
    error ||= StandardError.new('No key in the JWKS verified the token') unless decoded_token
    user_id = [payload['iss'], payload['sub']].join('|')

    nonce = payload['nonce']
    error ||= NonceNotMatching.new("Nonce in id_token is not matching the nonce from the authentication request.") if nonce != cookies[:nonce]

    erb :index, locals: {
      payload: payload,
      nonce: nonce,
      header: payload.header,
      jwks_url: jwks_url,
      jwks: jwks,
      decoded_token: decoded_token,
      user_id: user_id,
      error: error
    }
  rescue => e
    render_go_on(e)
  end
end

get '/.well-known/promise.json' do
  etag ENV['HEROKU_SLUG_COMMIT'] || SecureRandom.uuid
  cache_control :public, :must_revalidate, :max_age => 60*5 # 5 minutes
  content_type 'application/json'
  {
    name: 'Sandbox',
    logo_url: 'https://upload.wikimedia.org/wikipedia/commons/d/d5/Minimalist_Sandbox_Icon.png',
    locale: 'en',
    admin_user_ids: [
      "c8189582-e3c1-4fcf-97a6-ee9649d10c61", # Anders localhost
      "82802bca-7290-4b76-ae27-4a75ed14b3c4" # Anders production
    ]
  }.to_json
end
