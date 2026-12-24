# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def issue(params)
    JWT.encode({ sub: params[:id] }, SIGNING_KEY, 'HS256')
  end
end
